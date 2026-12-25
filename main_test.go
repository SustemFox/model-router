package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mockProvider — фейковый OpenAI-провайдер.
func mockProvider(t *testing.T, name string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		json.Unmarshal(body, &req)
		if status != http.StatusOK {
			w.WriteHeader(status)
			fmt.Fprintf(w, `{"error":{"message":"mock failure %s"}}`, name)
			return
		}
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"при\"}}]}\n\n")
			fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":\"вет от %s\"}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n", name)
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":"ответ от %s (%s)"}}],"usage":{"prompt_tokens":100,"completion_tokens":50}}`, name, req.Model)
	}))
}

func testServer(t *testing.T, providers []Provider) (*httptest.Server, *Config) {
	t.Helper()
	cfg := &Config{
		StatsFile:   filepath.Join(t.TempDir(), "stats.jsonl"),
		MaxAttempts: 4,
		Providers:   providers,
	}
	srv := httptest.NewServer(newServer(cfg).handler())
	t.Cleanup(srv.Close)
	return srv, cfg
}

func chat(t *testing.T, baseURL, model, content string, stream bool) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`{"model":%q,"stream":%v,"messages":[{"role":"user","content":%q}]}`, model, stream, content)
	resp, err := http.Post(baseURL+"/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(data)
}

func threeProviders(t *testing.T) []Provider {
	eco := mockProvider(t, "eco", 200)
	bal := mockProvider(t, "bal", 200)
	exp := mockProvider(t, "exp", 200)
	t.Cleanup(func() { eco.Close(); bal.Close(); exp.Close() })
	return []Provider{
		{Name: "eco", BaseURL: eco.URL + "/v1", Model: "eco-model", Level: "economy", PriceInPer1M: 1, PriceOutPer1M: 2},
		{Name: "bal", BaseURL: bal.URL + "/v1", Model: "bal-model", Level: "balanced", PriceInPer1M: 3, PriceOutPer1M: 15},
		{Name: "exp", BaseURL: exp.URL + "/v1", Model: "exp-model", Level: "expert", PriceInPer1M: 15, PriceOutPer1M: 75},
	}
}

func TestAutoRoutingRules(t *testing.T) {
	srv, _ := testServer(t, threeProviders(t))

	// простой короткий вопрос -> economy
	code, body := chat(t, srv.URL, "auto", "привет, как дела?", false)
	if code != 200 || !strings.Contains(body, "ответ от eco") {
		t.Errorf("простой запрос: code=%d body=%s", code, body)
	}

	// код + ошибка + длинный текст -> balanced или выше, не economy
	long := "```go\n" + strings.Repeat("x := 1\n", 800) + "```\nerror: undefined reference"
	code, body = chat(t, srv.URL, "auto", long, false)
	if code != 200 || strings.Contains(body, "ответ от eco") {
		t.Errorf("код с ошибкой не должен идти в economy: code=%d body=%s", code, body)
	}

	// ядро/драйверы -> expert
	code, body = chat(t, srv.URL, "auto", "портирую ядро 5.4, драйвер дисплея не работает", false)
	if code != 200 || !strings.Contains(body, "ответ от exp") {
		t.Errorf("ядро должно идти в expert: code=%d body=%s", code, body)
	}

	// алиасы уровней напрямую
	code, body = chat(t, srv.URL, "balanced", "привет", false)
	if code != 200 || !strings.Contains(body, "ответ от bal") {
		t.Errorf("balanced: code=%d body=%s", code, body)
	}
	code, body = chat(t, srv.URL, "auto-kernel", "привет", false)
	if code != 200 || !strings.Contains(body, "ответ от exp") {
		t.Errorf("auto-kernel: code=%d body=%s", code, body)
	}
	// auto-code: минимум balanced
	code, body = chat(t, srv.URL, "auto-code", "привет", false)
	if code != 200 || strings.Contains(body, "ответ от eco") {
		t.Errorf("auto-code не должен идти в economy: code=%d body=%s", code, body)
	}
}

func TestFallbackAndEscalation(t *testing.T) {
	badEco := mockProvider(t, "bad-eco", 429)
	goodEco := mockProvider(t, "good-eco", 200)
	exp := mockProvider(t, "exp", 200)
	defer badEco.Close()
	defer goodEco.Close()
	defer exp.Close()

	// первый economy упал с 429 -> второй economy
	srv, _ := testServer(t, []Provider{
		{Name: "bad-eco", BaseURL: badEco.URL + "/v1", Model: "m1", Level: "economy"},
		{Name: "good-eco", BaseURL: goodEco.URL + "/v1", Model: "m2", Level: "economy"},
		{Name: "exp", BaseURL: exp.URL + "/v1", Model: "m3", Level: "expert"},
	})
	code, body := chat(t, srv.URL, "economy", "привет", false)
	if code != 200 || !strings.Contains(body, "ответ от good-eco") {
		t.Errorf("fallback внутри уровня: code=%d body=%s", code, body)
	}

	// все economy упали -> эскалация в expert
	srv2, _ := testServer(t, []Provider{
		{Name: "bad-eco", BaseURL: badEco.URL + "/v1", Model: "m1", Level: "economy"},
		{Name: "exp", BaseURL: exp.URL + "/v1", Model: "m3", Level: "expert"},
	})
	code, body = chat(t, srv2.URL, "economy", "привет", false)
	if code != 200 || !strings.Contains(body, "ответ от exp") {
		t.Errorf("эскалация в expert: code=%d body=%s", code, body)
	}

	// все упали -> 502
	srv3, _ := testServer(t, []Provider{
		{Name: "bad-eco", BaseURL: badEco.URL + "/v1", Model: "m1", Level: "economy"},
	})
	code, _ = chat(t, srv3.URL, "economy", "привет", false)
	if code != http.StatusBadGateway {
		t.Errorf("все упали: ожидался 502, получен %d", code)
	}
}

func TestStreaming(t *testing.T) {
	srv, cfg := testServer(t, threeProviders(t))
	code, body := chat(t, srv.URL, "economy", "привет", true)
	if code != 200 {
		t.Fatalf("стриминг: code=%d body=%s", code, body)
	}
	if !strings.Contains(body, "вет от eco") || !strings.Contains(body, "[DONE]") {
		t.Errorf("стриминг: неполный ответ: %s", body)
	}
	// usage из стрима попал в статистику
	recs, err := readStats(cfg.StatsFile)
	if err != nil || len(recs) != 1 {
		t.Fatalf("статистика стриминга: recs=%v err=%v", recs, err)
	}
	if recs[0].PromptTokens != 10 || recs[0].OutputTokens != 5 || !recs[0].Success {
		t.Errorf("статистика стриминга неверна: %+v", recs[0])
	}
}

func TestStatsAndSummary(t *testing.T) {
	srv, cfg := testServer(t, threeProviders(t))
	chat(t, srv.URL, "economy", "привет", false) // 100+50 токенов, цена 1/2 -> 0.0002
	chat(t, srv.URL, "expert", "привет", false)  // 100+50, цена 15/75 -> 0.00525

	recs, err := readStats(cfg.StatsFile)
	if err != nil || len(recs) != 2 {
		t.Fatalf("статистика: recs=%d err=%v", len(recs), err)
	}
	sum := summarize(cfg, recs)
	if sum.Requests != 2 || sum.Successes != 2 {
		t.Errorf("сводка: %+v", sum)
	}
	if sum.CountByLvl["economy"] != 1 || sum.CountByLvl["expert"] != 1 {
		t.Errorf("сводка по уровням: %+v", sum.CountByLvl)
	}
	// экономия: первый запрос на expert стоил бы 0.00525 вместо 0.0002
	wantSaved := 0.00525 - 0.0002
	if diff := sum.Saved - wantSaved; diff > 1e-9 || diff < -1e-9 {
		t.Errorf("экономия: получено %.8f, ожидалось %.8f", sum.Saved, wantSaved)
	}

	// эндпоинт /stats
	resp, err := http.Get(srv.URL + "/stats")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sumJSON summary
	if err := json.NewDecoder(resp.Body).Decode(&sumJSON); err != nil {
		t.Fatal(err)
	}
	if sumJSON.Requests != 2 {
		t.Errorf("/stats: %+v", sumJSON)
	}
}

func TestModelsEndpoint(t *testing.T) {
	srv, _ := testServer(t, threeProviders(t))
	resp, err := http.Get(srv.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	for _, alias := range aliases {
		if !strings.Contains(string(data), `"`+alias+`"`) {
			t.Errorf("/v1/models: нет алиаса %s: %s", alias, data)
		}
	}
}

func TestClassifierByModel(t *testing.T) {
	// классификатор отвечает "expert" на всё
	classifier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"expert"}}],"usage":{"prompt_tokens":5,"completion_tokens":1}}`)
	}))
	defer classifier.Close()
	providers := threeProviders(t)
	providers = append(providers, Provider{Name: "classifier", BaseURL: classifier.URL + "/v1", Model: "cheap", Level: "economy"})

	cfg := &Config{
		StatsFile:   filepath.Join(t.TempDir(), "stats.jsonl"),
		MaxAttempts: 4,
		Classifier:  Classifier{Enabled: true, Provider: "classifier"},
		Providers:   providers,
	}
	srv := httptest.NewServer(newServer(cfg).handler())
	defer srv.Close()

	// простой запрос, но классификатор сказал expert
	code, body := chat(t, srv.URL, "auto", "привет", false)
	if code != 200 || !strings.Contains(body, "ответ от exp") {
		t.Errorf("классификатор-модель: code=%d body=%s", code, body)
	}
}

func TestExampleConfigValid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, exampleConfig, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("пример конфига невалиден: %v", err)
	}
	if len(cfg.Providers) < 3 {
		t.Errorf("в примере мало провайдеров: %d", len(cfg.Providers))
	}
	levels := map[string]bool{}
	for _, p := range cfg.Providers {
		levels[p.Level] = true
	}
	for _, lvl := range levelNames {
		if !levels[lvl] {
			t.Errorf("в примере нет провайдера уровня %s", lvl)
		}
	}
}
