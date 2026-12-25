package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuiltinPricesAndLookup(t *testing.T) {
	tab := loadPrices(t.TempDir() + "/prices.json")
	if p, ok := tab.lookup("gpt-6.2-sol"); !ok || p.In != 2 || p.Out != 10 {
		t.Fatalf("sol price %+v %v", p, ok)
	}
	if p, ok := tab.lookup("deepseek/deepseek-v4-pro-0813"); !ok || p.In != 1.32 {
		t.Fatalf("deepseek price %+v", p)
	}
	if p, ok := tab.lookup("deepseek-v4-flash-0731:free"); !ok || p.In != 0 {
		t.Fatalf("free price %+v", p)
	}
	if _, ok := tab.lookup("no-such-model"); ok {
		t.Fatal("unknown model priced")
	}
}

func TestPricesUpdateFromMockCatalog(t *testing.T) {
	cat := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"id":"openai/gpt-6.2-sol","pricing":{"prompt":"0.000003","completion":"0.000012"}},
		{"id":"x-ai/grok-4.7","pricing":{"prompt":"0.000002","completion":"0.000006"}}]}`)
	}))
	defer cat.Close()
	tab := loadPrices(t.TempDir() + "/prices.json")
	n, err := tab.updateFromCatalog(cat.Client(), cat.URL)
	if err != nil || n < 2 {
		t.Fatalf("update n=%d err=%v", n, err)
	}
	if p, _ := tab.lookup("gpt-6.2-sol"); p.In != 3 || p.Out != 12 {
		t.Fatalf("updated price %+v", p)
	}
	if tab.info()["source"] != pricesSource {
		t.Fatal("source not recorded")
	}
}

func TestOAuthProfilesFilled(t *testing.T) {
	for _, id := range []string{"claude-code", "codex", "grok", "github-copilot", "qwen-code", "kimi-coding", "gemini-cli"} {
		p := oauthProfileByID(id)
		if p == nil || p.ClientID == "" || p.TokenURL == "" {
			t.Fatalf("profile %s not filled: %+v", id, p)
		}
		if p.Flow != "device" && p.AuthorizeURL == "" {
			t.Fatalf("profile %s no authorize url", id)
		}
	}
	for _, id := range []string{"dsh", "custom"} {
		if p := oauthProfileByID(id); p == nil || p.Flow != "manual" {
			t.Fatalf("profile %s should be manual", id)
		}
	}
	if !strings.Contains(oauthRiskWarning, "блокировке") {
		t.Fatal("risk warning missing")
	}
}

func TestOAuthFlowMock(t *testing.T) {
	var gotForm string
	tok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		gotForm = r.Form.Encode()
		fmt.Fprint(w, `{"access_token":"at-1","refresh_token":"rt-1","expires_in":3600}`)
	}))
	defer tok.Close()
	cfg := &Config{Listen: "127.0.0.1:8317", StatsFile: t.TempDir() + "/s.jsonl",
		VaultFile: t.TempDir() + "/vault.json", MaxAttempts: 2}
	s := newServer(cfg)
	if err := s.vault.create("long test passphrase"); err != nil {
		t.Fatal(err)
	}
	acc := Account{ID: "a1", Name: "claude", Type: "oauth", ClientProfile: "claude-code",
		ClientID: "cid", TokenURL: tok.URL, Model: "claude-sonnet-5", Level: "expert", Enabled: true}
	s.vault.withData(true, func(d *vaultData) error { d.Accounts = append(d.Accounts, acc); return nil })
	u, err := s.oauthStartExtra("a1", "claude-code", "https://claude.ai/oauth/authorize",
		"cid", "user:inference", "https://platform.claude.com/oauth/code/callback", nil)
	if err != nil || !strings.Contains(u, "code_challenge=") {
		t.Fatalf("start %s %v", u, err)
	}
	// state из URL, код с #state как у Claude
	state := ""
	for _, kv := range strings.Split(strings.Split(u, "?")[1], "&") {
		if strings.HasPrefix(kv, "state=") {
			state = kv[6:]
		}
	}
	if err := s.oauthCallback("code123#"+state, state, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotForm, "code=code123") || !strings.Contains(gotForm, "code_verifier=") {
		t.Fatalf("token form %s", gotForm)
	}
	s.vault.withData(false, func(d *vaultData) error {
		if d.Accounts[0].Secret != "at-1" || d.Accounts[0].Refresh != "rt-1" {
			t.Fatalf("tokens not saved %+v", d.Accounts[0])
		}
		return nil
	})
}

func TestDeviceFlowMock(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"device_code":"dc1","user_code":"ABCD","verification_uri":"https://example.com/device","interval":5}`)
	})
	calls := 0
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"authorization_pending"}`)
			return
		}
		fmt.Fprint(w, `{"access_token":"at-2","expires_in":3600}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cfg := &Config{Listen: "127.0.0.1:8317", StatsFile: t.TempDir() + "/s.jsonl",
		VaultFile: t.TempDir() + "/vault.json", MaxAttempts: 2}
	s := newServer(cfg)
	s.vault.create("long test passphrase")
	acc := Account{ID: "a2", Name: "gh", Type: "oauth", ClientProfile: "github-copilot",
		ClientID: "cid", TokenURL: srv.URL + "/token", Model: "gpt-6.2-sol", Level: "expert", Enabled: true}
	s.vault.withData(true, func(d *vaultData) error { d.Accounts = append(d.Accounts, acc); return nil })
	prof := &oauthProfile{ID: "github-copilot", Flow: "device", DeviceURL: srv.URL + "/device"}
	out, err := s.deviceStart(&acc, prof)
	if err != nil || out["user_code"] != "ABCD" {
		t.Fatalf("device start %v %v", out, err)
	}
	done, err := s.devicePoll(out["device_id"].(string))
	if err != nil || done {
		t.Fatalf("pending poll done=%v err=%v", done, err)
	}
	done, err = s.devicePoll(out["device_id"].(string))
	if err != nil || !done {
		t.Fatalf("final poll done=%v err=%v", done, err)
	}
}
