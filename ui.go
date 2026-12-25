package main

import (
	_ "embed"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

//go:embed ui.html
var uiHTML []byte

// Пресеты для карточек провайдеров в UI (по образцу OmniRoute: карточка
// с иконкой и одной кнопкой). model_default подставляется сам, чтобы
// обычному пользователю не надо было знать точное имя модели;
// oauth_profile — готовый профиль подписки для этого провайдера.
var presets = []map[string]any{
	{"id": "plusvibe", "name": "plusvibeapi", "kind": "openai", "base_url": "https://plusvibeapi.ru/v1", "model_hint": "deepseek-v4-flash-0731:free", "model_default": "deepseek-v4-flash-0731:free", "icon": "P", "color": "#6c5ce7", "tagline": "Агрегатор: GPT, Claude, DeepSeek и бесплатные модели", "oauth_profile": ""},
	{"id": "openai", "name": "OpenAI (GPT)", "kind": "openai", "base_url": "https://api.openai.com/v1", "model_hint": "gpt-…", "model_default": "gpt-6.2-sol", "icon": "O", "color": "#10a37f", "tagline": "Подписка ChatGPT или API-ключ", "oauth_profile": "codex"},
	{"id": "anthropic", "name": "Anthropic Claude", "kind": "anthropic", "base_url": "https://api.anthropic.com", "model_hint": "claude-…", "model_default": "claude-sonnet-5", "icon": "C", "color": "#d97757", "tagline": "Подписка Claude или API-ключ", "oauth_profile": "claude-code"},
	{"id": "xai", "name": "xAI Grok", "kind": "openai", "base_url": "https://api.x.ai/v1", "model_hint": "grok-…", "model_default": "grok-4.7", "icon": "X", "color": "#e8e8e8", "tagline": "Подписка Grok или API-ключ", "oauth_profile": "grok"},
	{"id": "gemini", "name": "Google Gemini", "kind": "gemini", "base_url": "https://generativelanguage.googleapis.com", "model_hint": "gemini-…", "model_default": "gemini-3.8-flash", "icon": "G", "color": "#4285f4", "tagline": "Google-аккаунт или API-ключ", "oauth_profile": "gemini-cli"},
	{"id": "deepseek", "name": "DeepSeek", "kind": "openai", "base_url": "https://api.deepseek.com/v1", "model_hint": "deepseek-…", "model_default": "deepseek-v4-pro", "icon": "D", "color": "#4d6bfe", "tagline": "Дешёвые сильные модели, API-ключ", "oauth_profile": ""},
	{"id": "glm", "name": "GLM (Zhipu)", "kind": "openai", "base_url": "https://open.bigmodel.cn/api/paas/v4", "model_hint": "glm-…", "model_default": "glm-5.2", "icon": "Z", "color": "#3859ff", "tagline": "API-ключ, есть бесплатные модели", "oauth_profile": ""},
	{"id": "custom", "name": "Свой провайдер", "kind": "openai", "base_url": "", "model_hint": "", "model_default": "", "icon": "+", "color": "#555", "tagline": "Любой OpenAI-совместимый адрес", "oauth_profile": "custom"},
}

func (s *server) registerUI(mux *http.ServeMux) {
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(uiHTML)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/ui", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/api/ui/state", s.uiState)
	mux.HandleFunc("/api/ui/unlock", s.uiUnlock)
	mux.HandleFunc("/api/ui/create", s.uiCreate)
	mux.HandleFunc("/api/ui/lock", s.uiAuth(s.uiLock))
	mux.HandleFunc("/api/ui/accounts", s.uiAuth(s.uiAccounts))
	mux.HandleFunc("/api/ui/accounts/delete", s.uiAuth(s.uiAccountDelete))
	mux.HandleFunc("/api/ui/settings", s.uiAuth(s.uiSettings))
	mux.HandleFunc("/api/ui/change-password", s.uiAuth(s.uiChangePassword))
	mux.HandleFunc("/api/ui/export", s.uiAuth(s.uiExport))
	mux.HandleFunc("/api/ui/import", s.uiImport)
	mux.HandleFunc("/api/ui/stats", s.uiAuth(s.uiStats))
	mux.HandleFunc("/api/ui/tunnels", s.uiAuth(s.uiTunnels))
	mux.HandleFunc("/api/ui/tunnels/start", s.uiAuth(s.uiTunnelStart))
	mux.HandleFunc("/api/ui/tunnels/stop", s.uiAuth(s.uiTunnelStop))
	mux.HandleFunc("/api/ui/oauth/start", s.uiAuth(s.uiOAuthStart))
	mux.HandleFunc("/api/ui/oauth/callback", s.uiOAuthCallback)
	mux.HandleFunc("/api/ui/oauth/paste", s.uiAuth(s.uiOAuthPaste))
	mux.HandleFunc("/api/ui/oauth/device-poll", s.uiAuth(s.uiDevicePoll))
	mux.HandleFunc("/api/ui/prices", s.uiAuth(s.uiPrices))
	mux.HandleFunc("/api/ui/prices/update", s.uiAuth(s.uiPricesUpdate))
	mux.HandleFunc("/api/ui/proxy/check", s.uiAuth(s.uiProxyCheck))
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (s *server) newSession(w http.ResponseWriter) {
	tok := randomToken(32)
	s.sessMu.Lock()
	s.sessions[tok] = time.Now().Add(12 * time.Hour)
	s.sessMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "mr_session", Value: tok, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 12 * 3600})
}

func (s *server) uiAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("mr_session")
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "нужен вход в панель")
			return
		}
		s.sessMu.Lock()
		exp, ok := s.sessions[c.Value]
		s.sessMu.Unlock()
		if !ok || time.Now().After(exp) || !s.vault.unlocked() {
			writeJSONError(w, http.StatusUnauthorized, "сессия истекла или хранилище заблокировано")
			return
		}
		next(w, r)
	}
}

func (s *server) uiState(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, map[string]any{
		"vault_exists":   s.vault.exists(),
		"vault_unlocked": s.vault.unlocked(),
		"crypto":         CryptoInfo(),
		"presets":        presets,
		"oauth_profiles": oauthProfiles,
		"oauth_warning":  oauthRiskWarning,
		"prices":         s.prices.info(),
		"aliases":        aliases,
		"listen":         s.cfg.Listen,
	})
}

func (s *server) uiCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if readJSON(r, &in) != nil {
		writeJSONError(w, 400, "невалидный JSON")
		return
	}
	if err := s.vault.create(in.Password); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	s.newSession(w)
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiUnlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string `json:"password"`
	}
	if readJSON(r, &in) != nil {
		writeJSONError(w, 400, "невалидный JSON")
		return
	}
	if err := s.vault.unlock(in.Password); err != nil {
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}
	s.newSession(w)
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiLock(w http.ResponseWriter, r *http.Request) {
	s.vault.lock()
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		var out []map[string]any
		err := s.vault.withData(false, func(d *vaultData) error {
			for _, a := range d.Accounts {
				out = append(out, a.public())
			}
			return nil
		})
		if err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		if out == nil {
			out = []map[string]any{}
		}
		jsonOut(w, map[string]any{"accounts": out})
		return
	}
	var a Account
	if readJSON(r, &a) != nil {
		writeJSONError(w, 400, "невалидный JSON")
		return
	}
	if a.Name == "" || a.Model == "" || a.BaseURL == "" {
		writeJSONError(w, 400, "нужны имя, модель и base URL")
		return
	}
	if _, ok := levelOrder[a.Level]; !ok {
		writeJSONError(w, 400, "уровень: economy|balanced|expert")
		return
	}
	if a.Kind == "" {
		a.Kind = "openai"
	}
	if a.Type == "" {
		a.Type = "api_key"
	}
	if a.Type == "oauth" {
		if p := oauthProfileByID(a.ClientProfile); p != nil && p.Flow != "manual" {
			// готовые значения профиля; ручные поля пользователя не затираем
			if a.ClientID == "" {
				a.ClientID = p.ClientID
			}
			if a.AuthorizeURL == "" {
				a.AuthorizeURL = p.AuthorizeURL
			}
			if a.TokenURL == "" {
				a.TokenURL = p.TokenURL
			}
			if a.Scope == "" {
				a.Scope = p.Scope
			}
			if a.RedirectURI == "" {
				a.RedirectURI = p.RedirectURI
			}
		}
	}
	if a.PriceIn == 0 && a.PriceOut == 0 {
		if p, ok := s.prices.lookup(a.Model); ok {
			a.PriceIn, a.PriceOut = p.In, p.Out
		}
	}
	err := s.vault.withData(true, func(d *vaultData) error {
		if a.ID == "" {
			a.ID = randomToken(9)
			d.Accounts = append(d.Accounts, a)
			return nil
		}
		for i := range d.Accounts {
			if d.Accounts[i].ID == a.ID {
				if a.Secret == "" {
					a.Secret = d.Accounts[i].Secret // пустой секрет = не менять
				}
				if a.Refresh == "" {
					a.Refresh = d.Accounts[i].Refresh
				}
				if a.ProxyURL == "" {
					a.ProxyURL = d.Accounts[i].ProxyURL // пустой прокси = не менять
				}
				d.Accounts[i] = a
				return nil
			}
		}
		d.Accounts = append(d.Accounts, a)
		return nil
	})
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true, "id": a.ID})
}

func (s *server) uiAccountDelete(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	readJSON(r, &in)
	err := s.vault.withData(true, func(d *vaultData) error {
		out := d.Accounts[:0]
		for _, a := range d.Accounts {
			if a.ID != in.ID {
				out = append(out, a)
			}
		}
		d.Accounts = out
		return nil
	})
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		var out map[string]any
		s.vault.withData(false, func(d *vaultData) error {
			out = map[string]any{"router_key_set": d.RouterKey != "",
				"ngrok_token_set": d.NgrokToken != "", "idle_lock_min": d.IdleLockMin,
				"max_attempts": s.cfg.MaxAttempts, "classifier": s.cfg.Classifier}
			return nil
		})
		jsonOut(w, out)
		return
	}
	var in struct {
		RouterKey   *string `json:"router_key"`
		GenerateKey bool    `json:"generate_key"`
		NgrokToken  *string `json:"ngrok_token"`
		IdleLockMin *int    `json:"idle_lock_min"`
	}
	if readJSON(r, &in) != nil {
		writeJSONError(w, 400, "невалидный JSON")
		return
	}
	var generated string
	err := s.vault.withData(true, func(d *vaultData) error {
		if in.GenerateKey {
			generated = "mr-" + randomToken(32)
			d.RouterKey = generated
		} else if in.RouterKey != nil {
			d.RouterKey = *in.RouterKey
		}
		if in.NgrokToken != nil && *in.NgrokToken != "" {
			d.NgrokToken = *in.NgrokToken
		}
		if in.IdleLockMin != nil {
			d.IdleLockMin = *in.IdleLockMin
		}
		return nil
	})
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	// сгенерированный ключ показываем один раз
	jsonOut(w, map[string]any{"ok": true, "generated_key": generated})
}

func (s *server) uiChangePassword(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	readJSON(r, &in)
	if err := s.vault.changePassword(in.Old, in.New); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiExport(w http.ResponseWriter, r *http.Request) {
	raw, err := s.vault.export()
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=vault.json")
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

func (s *server) uiImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Password string          `json:"password"`
		Vault    json.RawMessage `json:"vault"`
	}
	if readJSON(r, &in) != nil {
		writeJSONError(w, 400, "невалидный JSON")
		return
	}
	if err := s.vault.importVault(in.Vault, in.Password); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	s.newSession(w)
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiStats(w http.ResponseWriter, r *http.Request) {
	recs, err := readStats(s.cfg.StatsFile)
	if err != nil && !strings.Contains(err.Error(), "no such file") {
		writeJSONError(w, 500, err.Error())
		return
	}
	journal := recs
	if len(journal) > 50 {
		journal = journal[len(journal)-50:]
	}
	jsonOut(w, map[string]any{"summary": summarize(s.cfg, recs), "journal": journal})
}

func (s *server) uiTunnels(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, map[string]any{"tunnels": s.tunnels.status(),
		"tailscale": tailscaleStatus(), "router_key_set": s.routerKey() != ""})
}

func (s *server) uiTunnelStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind string `json:"kind"`
	}
	readJSON(r, &in)
	// наружу только с ключом доступа: нет ключа — генерируем и показываем
	var generated string
	if s.routerKey() == "" {
		err := s.vault.withData(true, func(d *vaultData) error {
			generated = "mr-" + randomToken(32)
			d.RouterKey = generated
			return nil
		})
		if err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
	}
	var ngrokToken string
	s.vault.withData(false, func(d *vaultData) error { ngrokToken = d.NgrokToken; return nil })
	st, err := s.tunnels.start(in.Kind, s.cfg.Listen, ngrokToken)
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"tunnel": st, "generated_key": generated,
		"warning": "публичный адрес + ключ доступа обязателен: клиенты снаружи должны слать Authorization: Bearer <ключ роутера>"})
}

func (s *server) uiTunnelStop(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind string `json:"kind"`
	}
	readJSON(r, &in)
	s.tunnels.stop(in.Kind)
	jsonOut(w, map[string]any{"ok": true})
}

func (s *server) uiOAuthStart(w http.ResponseWriter, r *http.Request) {
	var in struct {
		AccountID string `json:"account_id"`
	}
	readJSON(r, &in)
	var acc *Account
	s.vault.withData(false, func(d *vaultData) error {
		for i := range d.Accounts {
			if d.Accounts[i].ID == in.AccountID {
				cp := d.Accounts[i]
				acc = &cp
			}
		}
		return nil
	})
	if acc == nil {
		writeJSONError(w, 400, "аккаунт не найден: сначала сохрани аккаунт")
		return
	}
	prof := oauthProfileByID(acc.ClientProfile)
	if prof != nil && prof.Flow == "device" {
		out, err := s.deviceStart(acc, prof)
		if err != nil {
			writeJSONError(w, 400, err.Error())
			return
		}
		out["flow"] = "device"
		out["warning"] = oauthRiskWarning
		jsonOut(w, out)
		return
	}
	redirect := acc.RedirectURI
	if redirect == "" {
		redirect = "http://" + s.cfg.Listen + "/api/ui/oauth/callback"
	}
	var extra map[string]string
	if prof != nil {
		extra = prof.Extra
		if prof.LoopbackPort > 0 {
			path := "/callback"
			if prof.ID == "codex" || prof.ID == "openai" {
				path = "/auth/callback"
			}
			s.loopbackListener(prof.LoopbackPort, path)
		}
	}
	u, err := s.oauthStartExtra(acc.ID, acc.ClientProfile, acc.AuthorizeURL, acc.ClientID, acc.Scope, redirect, extra)
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	flow := "code"
	if prof != nil {
		flow = prof.Flow
	}
	jsonOut(w, map[string]any{"authorize_url": u, "redirect_uri": redirect,
		"flow": flow, "warning": oauthRiskWarning})
}

// uiOAuthPaste: Claude показывает код на своей странице — пользователь
// вставляет его (или весь callback URL) в панель.
func (s *server) uiOAuthPaste(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	readJSON(r, &in)
	code, state := in.Code, ""
	if strings.Contains(code, "code=") {
		if u, err := parseCallbackURL(code); err == nil {
			code, state = u[0], u[1]
		}
	}
	if state == "" {
		// берём единственную свежую pending-сессию
		s.oauthMu.Lock()
		for st, p := range s.oauth {
			if time.Since(p.created) < 15*time.Minute {
				state = st
			}
		}
		s.oauthMu.Unlock()
	}
	if err := s.oauthCallback(code, state, ""); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true})
}

func parseCallbackURL(raw string) ([2]string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return [2]string{}, err
	}
	return [2]string{u.Query().Get("code"), u.Query().Get("state")}, nil
}

func (s *server) uiDevicePoll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		DeviceID string `json:"device_id"`
	}
	readJSON(r, &in)
	done, err := s.devicePoll(in.DeviceID)
	if err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	jsonOut(w, map[string]any{"done": done})
}

func (s *server) uiPrices(w http.ResponseWriter, r *http.Request) {
	jsonOut(w, s.prices.info())
}

func (s *server) uiPricesUpdate(w http.ResponseWriter, r *http.Request) {
	n, err := s.prices.updateFromCatalog(s.client, pricesCatalogURL)
	if err != nil {
		writeJSONError(w, 502, "не удалось обновить цены: "+err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true, "models": n, "prices": s.prices.info()})
}

func (s *server) uiOAuthCallback(w http.ResponseWriter, r *http.Request) {
	redirect := "http://" + s.cfg.Listen + "/api/ui/oauth/callback"
	err := s.oauthCallback(r.URL.Query().Get("code"), r.URL.Query().Get("state"), redirect)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil {
		io.WriteString(w, "<p>OAuth не удался: "+err.Error()+"</p><p><a href=\"/ui\">Вернуться в панель</a></p>")
		return
	}
	io.WriteString(w, "<p>Подписка подключена, токены сохранены в хранилище.</p><p><a href=\"/ui\">Вернуться в панель</a></p>")
}

func (s *server) uiProxyCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ProxyURL  string `json:"proxy_url"`
		AccountID string `json:"account_id"`
		TestURL   string `json:"test_url"`
	}
	readJSON(r, &in)
	proxyURL := in.ProxyURL
	if proxyURL == "" && in.AccountID != "" {
		s.vault.withData(false, func(d *vaultData) error {
			for _, a := range d.Accounts {
				if a.ID == in.AccountID {
					proxyURL = a.ProxyURL
				}
			}
			return nil
		})
	}
	if proxyURL == "" {
		writeJSONError(w, 400, "укажи прокси или сохрани аккаунт с прокси")
		return
	}
	out, err := s.checkProxy(proxyURL, in.TestURL)
	if err != nil {
		writeJSONError(w, 502, err.Error())
		return
	}
	jsonOut(w, map[string]any{"ok": true, "proxy": maskProxy(proxyURL), "result": out})
}
