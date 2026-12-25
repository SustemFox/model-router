package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxyMaskAndCheck(t *testing.T) {
	if got := maskProxy("socks5://user:secret@1.2.3.4:1080"); got != "socks5://1.2.3.4:1080" {
		t.Fatalf("mask %s", got)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"9.9.9.9"}`)
	}))
	defer target.Close()
	viaProxy := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		viaProxy = true
		resp, err := http.Get(r.URL.String())
		if err != nil {
			w.WriteHeader(502)
			return
		}
		defer resp.Body.Close()
		buf := make([]byte, 256)
		n, _ := resp.Body.Read(buf)
		w.Write(buf[:n])
	}))
	defer proxy.Close()
	cfg := &Config{Listen: "127.0.0.1:8317", StatsFile: t.TempDir() + "/s.jsonl",
		VaultFile: t.TempDir() + "/vault.json", MaxAttempts: 2}
	s := newServer(cfg)
	out, err := s.checkProxy(proxy.URL, target.URL)
	if err != nil || !viaProxy || !strings.Contains(out, "9.9.9.9") {
		t.Fatalf("check out=%s via=%v err=%v", out, viaProxy, err)
	}
	if _, err := s.checkProxy("socks5://127.0.0.1:1", target.URL); err == nil ||
		!strings.Contains(err.Error(), "прокси") {
		t.Fatalf("bad proxy err=%v", err)
	}
	if _, err := s.clientFor("ftp://x:21"); err == nil {
		t.Fatal("ftp proxy accepted")
	}
}

func TestBadProxyFallbackToNextAccount(t *testing.T) {
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer good.Close()
	cfg := &Config{Listen: "127.0.0.1:8317", StatsFile: t.TempDir() + "/s.jsonl",
		VaultFile: t.TempDir() + "/vault.json", MaxAttempts: 4,
		Providers: []Provider{
			{Name: "bad-proxy", BaseURL: good.URL + "/v1", Model: "m", Level: "economy",
				ProxyURL: "socks5://127.0.0.1:1"},
			{Name: "good", BaseURL: good.URL + "/v1", Model: "m", Level: "economy"},
		}}
	s := newServer(cfg)
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"economy","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 512)
	n, _ := resp.Body.Read(buf)
	if resp.StatusCode != 200 || !strings.Contains(string(buf[:n]), "ok") {
		t.Fatalf("fallback status=%d body=%s", resp.StatusCode, buf[:n])
	}
}
