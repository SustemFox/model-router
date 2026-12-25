package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultCrypto(t *testing.T) {
	dir := t.TempDir()
	v := newVault(filepath.Join(dir, "vault.json"))
	if err := v.create("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	err := v.withData(true, func(d *vaultData) error {
		d.Accounts = append(d.Accounts, Account{ID: "1", Name: "a", Model: "m",
			BaseURL: "https://example.com/v1", Level: "economy", Secret: "sk-secret", Enabled: true})
		d.RouterKey = "mr-test"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(v.path)
	if strings.Contains(string(raw), "sk-secret") {
		t.Fatal("секрет виден в файле хранилища")
	}
	var env vaultEnvelope
	json.Unmarshal(raw, &env)
	if env.KDF != "Argon2id" || env.Cipher != "XChaCha20-Poly1305" || env.MLKEMCapsule == "" {
		t.Fatalf("не тот набор: %+v", env)
	}
	v2 := newVault(v.path)
	if err := v2.unlock("wrong password"); err == nil {
		t.Fatal("неверный пароль принят")
	}
	if err := v2.unlock("correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	// смена пароля
	if err := v2.changePassword("correct horse battery staple", "new long passphrase"); err != nil {
		t.Fatal(err)
	}
	v3 := newVault(v.path)
	if err := v3.unlock("correct horse battery staple"); err == nil {
		t.Fatal("старый пароль после смены принят")
	}
	if err := v3.unlock("new long passphrase"); err != nil {
		t.Fatal(err)
	}
	// блокировка по простою
	v3.withData(true, func(d *vaultData) error { d.IdleLockMin = 0; return nil })
	v3.lock()
	if v3.unlocked() {
		t.Fatal("хранилище не заблокировалось")
	}
	// экспорт/импорт
	exported, err := v3.export()
	if err != nil {
		t.Fatal(err)
	}
	v4 := newVault(filepath.Join(dir, "imported.json"))
	if err := v4.importVault(exported, "new long passphrase"); err != nil {
		t.Fatal(err)
	}
	if !v4.unlocked() {
		t.Fatal("импорт не разблокировал")
	}
}

func TestUIAndRouterKey(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Listen: "127.0.0.1:0", StatsFile: filepath.Join(dir, "stats.jsonl"),
		VaultFile: filepath.Join(dir, "vault.json"), MaxAttempts: 2}
	srv := newServer(cfg)
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	client := &http.Client{}

	// UI отдаётся
	resp, err := client.Get(ts.URL + "/ui")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("ui: %v %v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Argon2id") && !strings.Contains(string(body), "cryptoInfo") {
		t.Fatal("в UI нет информации о криптографии")
	}
	// создание хранилища + сессия
	resp, err = client.Post(ts.URL+"/api/ui/create", "application/json",
		strings.NewReader(`{"password":"long passphrase here"}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("create: %v", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		t.Fatal("нет сессионной cookie")
	}
	// аккаунт через UI API
	req, _ := http.NewRequest("POST", ts.URL+"/api/ui/accounts",
		strings.NewReader(`{"name":"mock","preset":"custom","type":"api_key","kind":"openai","base_url":"https://example.com/v1","model":"m1","level":"economy","secret":"sk-x","enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = client.Do(req)
	if err != nil || resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("account save: %d %s", resp.StatusCode, b)
	}
	// секрет не отдаётся обратно
	req, _ = http.NewRequest("GET", ts.URL+"/api/ui/accounts", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, _ = client.Do(req)
	b, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(b), "sk-x") {
		t.Fatal("секрет утёк в UI API")
	}
	// ключ роутера: без него после генерации запросы отклоняются
	req, _ = http.NewRequest("POST", ts.URL+"/api/ui/settings", strings.NewReader(`{"generate_key":true}`))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, _ = client.Do(req)
	var gen struct {
		GeneratedKey string `json:"generated_key"`
	}
	json.NewDecoder(resp.Body).Decode(&gen)
	if gen.GeneratedKey == "" {
		t.Fatal("ключ роутера не сгенерирован")
	}
	resp, _ = client.Get(ts.URL + "/v1/models")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("без ключа ожидался 401, получил %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", ts.URL+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+gen.GeneratedKey)
	resp, _ = client.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("с ключом ожидался 200, получил %d", resp.StatusCode)
	}
}

func TestAnthropicAdapter(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "sk-ant-api-test" {
			t.Errorf("нет x-api-key")
		}
		io.WriteString(w, `{"content":[{"type":"text","text":"привет от claude"}],"usage":{"input_tokens":5,"output_tokens":7}}`)
	}))
	defer mock.Close()
	cfg := &Config{StatsFile: filepath.Join(t.TempDir(), "s.jsonl"), MaxAttempts: 1,
		Providers: []Provider{{Name: "claude", BaseURL: mock.URL, APIKey: "sk-ant-api-test",
			Model: "claude-test", Level: "expert", Kind: "anthropic"}}}
	srv := newServer(cfg)
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"expert","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "привет от claude") {
		t.Fatalf("ответ адаптера: %s", b)
	}
}

func TestGeminiAdapter(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"привет от gemini"}]}}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":4}}`)
	}))
	defer mock.Close()
	cfg := &Config{StatsFile: filepath.Join(t.TempDir(), "s.jsonl"), MaxAttempts: 1,
		Providers: []Provider{{Name: "gemini", BaseURL: mock.URL, APIKey: "k",
			Model: "gemini-test", Level: "balanced", Kind: "gemini"}}}
	srv := newServer(cfg)
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"balanced","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "привет от gemini") {
		t.Fatalf("ответ адаптера: %s", b)
	}
}
