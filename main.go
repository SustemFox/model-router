// model-router: OpenAI-совместимый роутер моделей.
//
// Клиенты (DSH, Codex CLI и др.) подключаются как к обычному OpenAI
// endpoint http://127.0.0.1:8317/v1 и выбирают модель-алиас:
// auto, economy, balanced, expert, auto-code, auto-kernel.
//
// Маршрутизация auto по умолчанию — правила-скрипты, без модели-«мозга»:
// длина запроса, код, ошибки компиляции, ключевые слова архитектуры/ядра.
// Опционально оценку сложности может делать дешёвая модель (classifier
// в конфиге, по умолчанию выключена).
package main

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed config.example.json
var exampleConfig []byte

type Provider struct {
	Name          string  `json:"name"`
	BaseURL       string  `json:"base_url"` // например https://api.deepseek.com/v1
	APIKey        string  `json:"api_key,omitempty"`
	APIKeyEnv     string  `json:"api_key_env,omitempty"` // имя переменной окружения с ключом
	Model         string  `json:"model"`
	Level         string  `json:"level"` // economy | balanced | expert
	PriceInPer1M  float64 `json:"price_in_per_1m"`
	PriceOutPer1M float64 `json:"price_out_per_1m"`
	Kind          string  `json:"kind,omitempty"`      // openai|anthropic|gemini
	ProxyURL      string  `json:"proxy_url,omitempty"` // прокси только этого провайдера; пароль — только в хранилище аккаунта
	AccountID     string  `json:"-"`
}

func (p Provider) key() string {
	if p.APIKeyEnv != "" {
		if v := os.Getenv(p.APIKeyEnv); v != "" {
			return v
		}
	}
	return p.APIKey
}

type Classifier struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"` // имя провайдера из списка
}

type Config struct {
	Listen       string     `json:"listen"`
	StatsFile    string     `json:"stats_file"`
	MaxAttempts  int        `json:"max_attempts"`
	RouterAPIKey string     `json:"router_api_key,omitempty"` // устарело: ключ теперь в хранилище
	VaultFile    string     `json:"vault_file,omitempty"`
	Classifier   Classifier `json:"classifier"`
	Providers    []Provider `json:"providers"`
}

var levelOrder = map[string]int{"economy": 0, "balanced": 1, "expert": 2}
var levelNames = []string{"economy", "balanced", "expert"}

var aliases = []string{"auto", "economy", "balanced", "expert", "auto-code", "auto-kernel"}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("конфиг %s: %w", path, err)
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8317"
	}
	if cfg.StatsFile == "" {
		cfg.StatsFile = "stats.jsonl"
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 4
	}
	for _, p := range cfg.Providers {
		if _, ok := levelOrder[p.Level]; !ok {
			return nil, fmt.Errorf("провайдер %q: неизвестный уровень %q (economy|balanced|expert)", p.Name, p.Level)
		}
	}
	return &cfg, nil
}

// ---------- маршрутизация ----------

type chatRequest struct {
	Model    string           `json:"model"`
	Stream   bool             `json:"stream"`
	Messages []map[string]any `json:"messages"`
	Tools    []any            `json:"tools,omitempty"`
	raw      map[string]any
}

func messageText(m map[string]any) string {
	switch c := m["content"].(type) {
	case string:
		return c
	case []any:
		var sb strings.Builder
		for _, part := range c {
			if pm, ok := part.(map[string]any); ok {
				if t, ok := pm["text"].(string); ok {
					sb.WriteString(t)
					sb.WriteByte('\n')
				}
			}
		}
		return sb.String()
	}
	return ""
}

var expertKeywords = []string{
	"ядро", "kernel", "драйвер", "driver", "архитектур", "architecture",
	"abi", "hal", "vendor", "dtb", "dts", "device tree", "binder",
	"selinux", "портир", "porting", "bbr", "планировщик", "scheduler",
	"race condition", "deadlock", "memory leak", "утечк",
}

var errorKeywords = []string{
	"error:", "ошибка", "exception", "traceback", "panic", "segfault",
	"undefined reference", "compilation failed", "build failed",
	"не компилир", "stack trace", "fatal:",
}

// classifyByRules оценивает сложность задачи правилами-скриптами.
// Возвращает стартовый уровень: economy, balanced или expert.
func classifyByRules(req *chatRequest) string {
	var sb strings.Builder
	for _, m := range req.Messages {
		sb.WriteString(messageText(m))
		sb.WriteByte('\n')
	}
	text := sb.String()
	lower := strings.ToLower(text)

	for _, kw := range expertKeywords {
		if strings.Contains(lower, kw) {
			return "expert"
		}
	}

	score := 0
	switch {
	case len(text) > 12000:
		score += 3
	case len(text) > 4000:
		score += 2
	case len(text) > 1200:
		score += 1
	}
	if strings.Contains(text, "```") {
		score++
	}
	for _, kw := range errorKeywords {
		if strings.Contains(lower, kw) {
			score++
			break
		}
	}
	if len(req.Messages) > 12 {
		score++
	}
	if len(req.Tools) > 0 {
		score++
	}

	switch {
	case score >= 4:
		return "expert"
	case score >= 2:
		return "balanced"
	default:
		return "economy"
	}
}

// startLevel определяет стартовый уровень по алиасу модели.
// Возвращает уровень и true, если алиас известен.
func startLevel(alias string, req *chatRequest) (string, bool) {
	switch alias {
	case "economy", "balanced", "expert":
		return alias, true
	case "auto":
		return classifyByRules(req), true
	case "auto-code":
		lvl := classifyByRules(req)
		if levelOrder[lvl] < levelOrder["balanced"] {
			lvl = "balanced"
		}
		return lvl, true
	case "auto-kernel":
		return "expert", true
	}
	return "", false
}

// candidates возвращает провайдеров для попыток: сначала стартовый уровень
// (в порядке конфига), затем уровни выше — эскалация.
func (s *server) candidates(start string) []Provider {
	var out []Provider
	for lvl := levelOrder[start]; lvl < len(levelNames); lvl++ {
		for _, p := range s.providers() {
			if levelOrder[p.Level] == lvl {
				out = append(out, p)
			}
		}
	}
	return out
}

func (s *server) providerByName(name string) *Provider {
	provs := s.providers()
	for i := range provs {
		if provs[i].Name == name {
			return &provs[i]
		}
	}
	return nil
}

// ---------- статистика ----------

type statRecord struct {
	Time         string  `json:"time"`
	Alias        string  `json:"alias"`
	Level        string  `json:"level,omitempty"`
	Provider     string  `json:"provider,omitempty"`
	Model        string  `json:"model,omitempty"`
	Attempts     int     `json:"attempts"`
	PromptTokens int     `json:"prompt_tokens,omitempty"`
	OutputTokens int     `json:"output_tokens,omitempty"`
	Cost         float64 `json:"cost"`
	Success      bool    `json:"success"`
	Error        string  `json:"error,omitempty"`
	DurationMs   int64   `json:"duration_ms"`
}

type statsWriter struct {
	mu   sync.Mutex
	path string
}

func (s *statsWriter) append(rec statRecord) {
	if s == nil || s.path == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("статистика: %v", err)
		return
	}
	defer f.Close()
	data, _ := json.Marshal(rec)
	f.Write(append(data, '\n'))
}

func readStats(path string) ([]statRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []statRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec statRecord
		if json.Unmarshal(line, &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, sc.Err()
}

type summary struct {
	Requests    int                `json:"requests"`
	Successes   int                `json:"successes"`
	Failures    int                `json:"failures"`
	TotalCost   float64            `json:"total_cost"`
	CostByLevel map[string]float64 `json:"cost_by_level"`
	CountByLvl  map[string]int     `json:"count_by_level"`
	ExpertCost  float64            `json:"expert_cost_estimate"` // те же токены по ценам expert
	Saved       float64            `json:"saved_vs_expert"`
}

func summarize(cfg *Config, recs []statRecord) summary {
	sum := summary{CostByLevel: map[string]float64{}, CountByLvl: map[string]int{}}
	// эталон expert: самый дешёвый провайдер уровня expert
	var expert *Provider
	for i := range cfg.Providers {
		p := &cfg.Providers[i]
		if p.Level != "expert" {
			continue
		}
		if expert == nil || p.PriceInPer1M+p.PriceOutPer1M < expert.PriceInPer1M+expert.PriceOutPer1M {
			expert = p
		}
	}
	for _, r := range recs {
		sum.Requests++
		if !r.Success {
			sum.Failures++
			continue
		}
		sum.Successes++
		sum.TotalCost += r.Cost
		sum.CostByLevel[r.Level] += r.Cost
		sum.CountByLvl[r.Level]++
		if expert != nil {
			sum.ExpertCost += costOf(*expert, r.PromptTokens, r.OutputTokens)
		}
	}
	sum.Saved = sum.ExpertCost - sum.TotalCost
	return sum
}

func costOf(p Provider, promptTokens, outputTokens int) float64 {
	return float64(promptTokens)/1e6*p.PriceInPer1M + float64(outputTokens)/1e6*p.PriceOutPer1M
}

// ---------- сервер ----------

type server struct {
	cfg      *Config
	client   *http.Client
	stats    *statsWriter
	vault    *Vault
	sessions map[string]time.Time
	sessMu   sync.Mutex
	tunnels  *tunnelManager
	oauth    map[string]*oauthPending
	oauthMu  sync.Mutex
	prices   *priceTable
	device   map[string]*devicePending
}

// providers: провайдеры из конфига (без секретов, ключи из env) плюс
// аккаунты из разблокированного хранилища.
func (s *server) providers() []Provider {
	out := append([]Provider{}, s.cfg.Providers...)
	for i := range out {
		if out[i].PriceInPer1M == 0 && out[i].PriceOutPer1M == 0 && s.prices != nil {
			if p, ok := s.prices.lookup(out[i].Model); ok {
				out[i].PriceInPer1M, out[i].PriceOutPer1M = p.In, p.Out
			}
		}
	}
	_ = s.vault.withData(false, func(d *vaultData) error {
		for _, a := range d.Accounts {
			if a.Enabled && a.Model != "" {
				out = append(out, a.toProvider())
			}
		}
		return nil
	})
	for i := range out {
		if out[i].PriceInPer1M == 0 && out[i].PriceOutPer1M == 0 && s.prices != nil {
			if p, ok := s.prices.lookup(out[i].Model); ok {
				out[i].PriceInPer1M, out[i].PriceOutPer1M = p.In, p.Out
			}
		}
	}
	return out
}

func (s *server) routerKey() string {
	key := s.cfg.RouterAPIKey
	_ = s.vault.withData(false, func(d *vaultData) error {
		if d.RouterKey != "" {
			key = d.RouterKey
		}
		return nil
	})
	return key
}

func newServer(cfg *Config) *server {
	return &server{
		cfg: cfg,
		client: &http.Client{
			Transport: &http.Transport{
				DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			},
		},
		stats:    &statsWriter{path: cfg.StatsFile},
		vault:    newVault(cfg.VaultFile),
		sessions: map[string]time.Time{},
		tunnels:  newTunnelManager(),
		oauth:    map[string]*oauthPending{},
		prices:   loadPrices("prices.json"),
		device:   map[string]*devicePending{},
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", s.handleChat)
	mux.HandleFunc("/v1/models", s.handleModels)
	mux.HandleFunc("/stats", s.handleStats)
	s.registerUI(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok"}`)
	})
	return mux
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": msg, "type": "router_error"},
	})
}

func (s *server) authorized(r *http.Request) bool {
	key := s.routerKey()
	if key == "" {
		// наружу без ключа нельзя: туннель включён, а ключа нет — отказ всем
		return !s.tunnels.anyRunning()
	}
	return r.Header.Get("Authorization") == "Bearer "+key
}

func (s *server) handleModels(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "неверный ключ роутера")
		return
	}
	type model struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		OwnedBy string `json:"owned_by"`
	}
	data := []model{}
	for _, a := range aliases {
		data = append(data, model{a, "model", "model-router"})
	}
	seen := map[string]bool{}
	for _, p := range s.providers() {
		if !seen[p.Model] {
			seen[p.Model] = true
			data = append(data, model{p.Model, "model", p.Name})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	recs, err := readStats(s.cfg.StatsFile)
	if err != nil && !os.IsNotExist(err) {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(summarize(s.cfg, recs))
}

// classifyByModel — опциональная оценка сложности дешёвой моделью.
// Возвращает "" при любой ошибке, тогда работают правила.
func (s *server) classifyByModel(req *chatRequest) string {
	if !s.cfg.Classifier.Enabled {
		return ""
	}
	p := s.providerByName(s.cfg.Classifier.Provider)
	if p == nil {
		return ""
	}
	var sb strings.Builder
	for _, m := range req.Messages {
		sb.WriteString(messageText(m))
		sb.WriteByte('\n')
	}
	text := sb.String()
	if len(text) > 4000 {
		text = text[:4000]
	}
	body, _ := json.Marshal(map[string]any{
		"model": p.Model,
		"messages": []map[string]string{
			{"role": "system", "content": "Оцени сложность задачи одним словом: economy (простая), balanced (средняя) или expert (архитектура, ядро, драйверы, сложный код). Ответь только этим словом."},
			{"role": "user", "content": text},
		},
		"max_tokens": 8,
	})
	httpReq, err := http.NewRequest(http.MethodPost, strings.TrimRight(p.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return ""
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if k := p.key(); k != "" {
		httpReq.Header.Set("Authorization", "Bearer "+k)
	}
	ctx, cancel := context.WithTimeout(httpReq.Context(), 20*time.Second)
	defer cancel()
	cl, cerr := s.clientFor(p.ProxyURL)
	if cerr != nil {
		return ""
	}
	resp, err := cl.Do(httpReq.WithContext(ctx))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(data, &parsed) != nil || len(parsed.Choices) == 0 {
		return ""
	}
	answer := strings.ToLower(strings.TrimSpace(parsed.Choices[0].Message.Content))
	for _, lvl := range levelNames {
		if strings.Contains(answer, lvl) {
			return lvl
		}
	}
	return ""
}

type usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
}

// tryProvider делает одну попытку. Возвращает true, если ответ отдан клиенту.
// При стриминге ответ считается отданным, как только пошёл первый байт.
func (s *server) tryProvider(w http.ResponseWriter, r *http.Request, p Provider, req *chatRequest) (bool, usage, string) {
	if p.AccountID != "" {
		if fresh, err := s.refreshAccountIfNeeded(p.AccountID); err == nil && fresh != "" {
			p.APIKey = fresh
		}
	}
	switch p.Kind {
	case "anthropic":
		return s.tryAnthropic(w, r, p, req)
	case "gemini":
		return s.tryGemini(w, r, p, req)
	}
	payload := make(map[string]any, len(req.raw))
	for k, v := range req.raw {
		payload[k] = v
	}
	payload["model"] = p.Model
	if req.Stream {
		// просим usage в стриме, чтобы считать стоимость
		if _, ok := payload["stream_options"]; !ok {
			payload["stream_options"] = map[string]any{"include_usage": true}
		}
	}
	body, _ := json.Marshal(payload)

	url := strings.TrimRight(p.BaseURL, "/") + "/chat/completions"
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, usage{}, err.Error()
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if k := p.key(); k != "" {
		httpReq.Header.Set("Authorization", "Bearer "+k)
	}

	cl, cerr := s.clientFor(p.ProxyURL)
	if cerr != nil {
		return false, usage{}, cerr.Error()
	}
	resp, err := cl.Do(httpReq)
	if err != nil {
		return false, usage{}, fmt.Sprintf("%s: %v", p.Name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return false, usage{}, fmt.Sprintf("%s: HTTP %d: %s", p.Name, resp.StatusCode, strings.TrimSpace(string(data)))
	}

	if req.Stream {
		return s.proxyStream(w, resp)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, usage{}, err.Error()
	}
	var parsed struct {
		Usage usage `json:"usage"`
	}
	json.Unmarshal(data, &parsed)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
	return true, parsed.Usage, ""
}

func (s *server) proxyStream(w http.ResponseWriter, resp *http.Response) (bool, usage, string) {
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	var u usage
	reader := bufio.NewReader(resp.Body)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			if bytes.HasPrefix(line, []byte("data:")) {
				payload := bytes.TrimSpace(line[5:])
				if !bytes.Equal(payload, []byte("[DONE]")) {
					var chunk struct {
						Usage *usage `json:"usage"`
					}
					if json.Unmarshal(payload, &chunk) == nil && chunk.Usage != nil {
						u = *chunk.Usage
					}
				}
			}
			if _, werr := w.Write(line); werr != nil {
				return true, u, "" // клиент отключился, ответ уже отдан
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	return true, u, ""
}

func (s *server) handleChat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "только POST")
		return
	}
	if !s.authorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "неверный ключ роутера")
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 64*1024*1024))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req chatRequest
	if err := json.Unmarshal(data, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "невалидный JSON: "+err.Error())
		return
	}
	if err := json.Unmarshal(data, &req.raw); err != nil {
		writeJSONError(w, http.StatusBadRequest, "невалидный JSON: "+err.Error())
		return
	}

	var cands []Provider
	var startLvl string
	if lvl, ok := startLevel(req.Model, &req); ok {
		startLvl = lvl
		if req.Model == "auto" {
			if byModel := s.classifyByModel(&req); byModel != "" {
				startLvl = byModel
			}
		}
		cands = s.candidates(startLvl)
	} else {
		// прямое имя модели провайдера
		for _, p := range s.providers() {
			if p.Model == req.Model || p.Name == req.Model {
				cands = append(cands, p)
			}
		}
		if len(cands) > 0 {
			startLvl = cands[0].Level
		}
	}
	if len(cands) == 0 {
		writeJSONError(w, http.StatusBadRequest,
			fmt.Sprintf("нет провайдеров для модели %q (уровень %q): проверь конфиг", req.Model, startLvl))
		return
	}

	rec := statRecord{Time: start.Format(time.RFC3339), Alias: req.Model}
	var lastErr string
	attempts := 0
	for _, p := range cands {
		if attempts >= s.cfg.MaxAttempts {
			break
		}
		attempts++
		ok, u, errMsg := s.tryProvider(w, r, p, &req)
		if ok {
			rec.Level = p.Level
			rec.Provider = p.Name
			rec.Model = p.Model
			rec.Attempts = attempts
			rec.PromptTokens = u.PromptTokens
			rec.OutputTokens = u.CompletionTokens
			rec.Cost = costOf(p, u.PromptTokens, u.CompletionTokens)
			rec.Success = true
			rec.DurationMs = time.Since(start).Milliseconds()
			s.stats.append(rec)
			log.Printf("%s -> %s/%s (%s), попыток %d, токенов %d+%d, стоимость %.6f",
				req.Model, p.Name, p.Model, p.Level, attempts, u.PromptTokens, u.CompletionTokens, rec.Cost)
			return
		}
		lastErr = errMsg
		log.Printf("попытка %d: %s/%s не удалась: %s", attempts, p.Name, p.Model, errMsg)
	}

	rec.Attempts = attempts
	rec.Success = false
	rec.Error = lastErr
	rec.DurationMs = time.Since(start).Milliseconds()
	s.stats.append(rec)
	writeJSONError(w, http.StatusBadGateway, "все провайдеры недоступны: "+lastErr)
}

// ---------- main ----------

func printSummary(cfg *Config) error {
	recs, err := readStats(cfg.StatsFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Println("Статистики пока нет: ни одного запроса.")
			return nil
		}
		return err
	}
	sum := summarize(cfg, recs)
	fmt.Printf("Запросов: %d (успешных %d, ошибок %d)\n", sum.Requests, sum.Successes, sum.Failures)
	levels := make([]string, 0, len(sum.CountByLvl))
	for lvl := range sum.CountByLvl {
		levels = append(levels, lvl)
	}
	sort.Slice(levels, func(i, j int) bool { return levelOrder[levels[i]] < levelOrder[levels[j]] })
	for _, lvl := range levels {
		fmt.Printf("  %-9s %4d запросов, стоимость %.6f\n", lvl, sum.CountByLvl[lvl], sum.CostByLevel[lvl])
	}
	fmt.Printf("Итого стоимость: %.6f\n", sum.TotalCost)
	fmt.Printf("Те же токены на expert стоили бы: %.6f\n", sum.ExpertCost)
	fmt.Printf("Сэкономлено против expert: %.6f\n", sum.Saved)
	return nil
}

func main() {
	log.SetFlags(log.Ltime)
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && (args[0] == "stats" || args[0] == "serve") {
		cmd = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("model-router", flag.ExitOnError)
	configPath := fs.String("config", "config.json", "путь к конфигу")
	noBrowser := fs.Bool("no-browser", false, "не открывать панель в браузере при запуске")
	fs.Parse(args)

	if _, err := os.Stat(*configPath); os.IsNotExist(err) && cmd == "serve" {
		// первый запуск: кладём пример конфига рядом и сразу стартуем,
		// аккаунты добавляются в панели, а не правкой конфига
		if err := os.WriteFile(*configPath, exampleConfig, 0o600); err == nil {
			abs, _ := filepath.Abs(*configPath)
			fmt.Printf("Первый запуск: создан конфиг %s\n", abs)
		}
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("%v", err)
	}

	if cmd == "stats" {
		if err := printSummary(cfg); err != nil {
			log.Fatalf("%v", err)
		}
		return
	}

	srv := newServer(cfg)
	fmt.Printf("model-router слушает http://%s/v1 (алиасы: %s)\n", cfg.Listen, strings.Join(aliases, ", "))
	fmt.Printf("панель управления: http://%s/ui\n", cfg.Listen)
	fmt.Println("Добавить аккаунт: открой панель, создай хранилище и нажми «Добавить аккаунт».")
	fmt.Printf("провайдеров в конфиге: %d, аккаунты и ключи — в зашифрованном хранилище (панель), статистика: %s\n", len(cfg.Providers), cfg.StatsFile)
	fmt.Println("Не закрывай это окно, пока роутер нужен. Остановка — Ctrl+C.")
	if !*noBrowser {
		go openBrowser("http://" + cfg.Listen + "/ui")
	}
	httpServer := &http.Server{Addr: cfg.Listen, Handler: srv.handler()}
	log.Fatal(httpServer.ListenAndServe())
}
