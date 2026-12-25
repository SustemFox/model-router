package main

// Цены официальных моделей: встроенная таблица из открытого каталога
// OpenRouter (https://openrouter.ai/api/v1/models, поле pricing, USD за
// токен), снята 2026-12-25. Кнопка в UI обновляет таблицу из того же
// каталога; офлайн работает встроенная/последняя сохранённая.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const pricesSource = "OpenRouter API (openrouter.ai/api/v1/models)"
const pricesBuiltinDate = "2026-12-25"
const pricesCatalogURL = "https://openrouter.ai/api/v1/models"

type modelPrice struct {
	In  float64 `json:"in_per_1m"`
	Out float64 `json:"out_per_1m"`
}

// USD за 1M токенов, вход/выход.
var builtinPrices = map[string]modelPrice{
	"openai/gpt-6.2-sol":              {2, 10},
	"gpt-6.2-sol":                     {2, 10},
	"openai/gpt-5.6-sol":              {5.5, 33},
	"openai/gpt-5.6-terra":            {2, 12},
	"openai/gpt-5.6-luna":             {0.2, 1.2},
	"anthropic/claude-sonnet-5":       {2, 10},
	"claude-sonnet-5":                 {2, 10},
	"anthropic/claude-sonnet-4.6":     {3, 15},
	"anthropic/claude-opus-5":         {5, 25},
	"claude-opus-5":                   {5, 25},
	"anthropic/claude-opus-4.8":       {5, 25},
	"x-ai/grok-4.7":                   {2, 6},
	"grok-4.7":                        {2, 6},
	"x-ai/grok-4.3":                   {1.25, 2.5},
	"google/gemini-3.8-flash":         {0.825, 4.125},
	"gemini-3.8-flash":                {0.825, 4.125},
	"google/gemini-3.1-pro-preview":   {2, 12},
	"deepseek/deepseek-v4-pro-0813":   {1.32, 3.96},
	"deepseek-v4-pro-0813":            {1.32, 3.96},
	"deepseek/deepseek-v4-flash-0731": {0.06, 0.18},
	"deepseek-v4-flash-0731":          {0.06, 0.18},
	"z-ai/glm-5.2":                    {0.62, 2.42},
	"glm-5.2":                         {0.62, 2.42},
	"z-ai/glm-5.3-flash":              {0.075, 0.25},
	"glm-5.3-flash":                   {0.075, 0.25},
	"qwen/qwen3.7-plus":               {0.32, 1.28},
	"moonshotai/kimi-k2.7-code":       {0.63, 3.5},
	"deepseek-v4-flash-0731:free":     {0, 0},
	"glm-5.3-flash:free":              {0, 0},
}

type priceTable struct {
	mu      sync.RWMutex
	Prices  map[string]modelPrice `json:"prices"`
	Source  string                `json:"source"`
	Updated string                `json:"updated"`
	path    string
}

func loadPrices(path string) *priceTable {
	t := &priceTable{Prices: map[string]modelPrice{}, Source: pricesSource,
		Updated: pricesBuiltinDate, path: path}
	for k, v := range builtinPrices {
		t.Prices[k] = v
	}
	if data, err := os.ReadFile(path); err == nil {
		var saved priceTable
		if json.Unmarshal(data, &saved) == nil && len(saved.Prices) > 0 {
			t.Prices, t.Source, t.Updated = saved.Prices, saved.Source, saved.Updated
		}
	}
	return t
}

func (t *priceTable) lookup(model string) (modelPrice, bool) {
	if strings.HasSuffix(model, ":free") {
		return modelPrice{}, true
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if p, ok := t.Prices[model]; ok {
		return p, true
	}
	if i := strings.LastIndex(model, "/"); i >= 0 {
		if p, ok := t.Prices[model[i+1:]]; ok {
			return p, true
		}
	}
	// модель без префикса провайдера против ключей с префиксом
	for k, p := range t.Prices {
		if strings.HasSuffix(k, "/"+model) {
			return p, true
		}
	}
	return modelPrice{}, false
}

func (t *priceTable) info() map[string]any {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return map[string]any{"source": t.Source, "updated": t.Updated, "models": len(t.Prices)}
}

// updateFromCatalog тянет цены из открытого каталога OpenRouter.
func (t *priceTable) updateFromCatalog(client *http.Client, url string) (int, error) {
	resp, err := client.Get(url)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("каталог цен: HTTP %d", resp.StatusCode)
	}
	var cat struct {
		Data []struct {
			ID      string `json:"id"`
			Pricing struct {
				Prompt     string `json:"prompt"`
				Completion string `json:"completion"`
			} `json:"pricing"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(&cat); err != nil {
		return 0, err
	}
	fresh := map[string]modelPrice{}
	for _, m := range cat.Data {
		in, e1 := strconv.ParseFloat(m.Pricing.Prompt, 64)
		out, e2 := strconv.ParseFloat(m.Pricing.Completion, 64)
		if e1 == nil && e2 == nil {
			fresh[m.ID] = modelPrice{In: in * 1e6, Out: out * 1e6}
			if i := strings.LastIndex(m.ID, "/"); i >= 0 {
				if _, ok := fresh[m.ID[i+1:]]; !ok {
					fresh[m.ID[i+1:]] = fresh[m.ID]
				}
			}
		}
	}
	if len(fresh) == 0 {
		return 0, fmt.Errorf("каталог цен пуст")
	}
	t.mu.Lock()
	t.Prices = fresh
	t.Source = pricesSource
	t.Updated = time.Now().Format("2006-01-02")
	saved, _ := json.Marshal(t)
	t.mu.Unlock()
	if t.path != "" {
		_ = os.WriteFile(t.path, saved, 0o644)
	}
	return len(fresh), nil
}
