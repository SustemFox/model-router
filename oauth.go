package main

// OAuth-подписки: стандартный Authorization Code + PKCE там, где провайдер
// официально даёт такой доступ. Никаких поддельных заголовков официальных
// приложений и обхода ограничений: если провайдер не даёт OAuth для
// подписки, в UI честно предлагается API-ключ или ручной токен с
// предупреждением о правилах провайдера.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type oauthPending struct {
	accountID string
	verifier  string
	redirect  string
	profileID string
	created   time.Time
}

type devicePending struct {
	accountID  string
	deviceCode string
	profileID  string
	created    time.Time
}

func pkcePair() (verifier, challenge string) {
	b := make([]byte, 32)
	rand.Read(b)
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return
}

// oauthStart возвращает URL авторизации; callback — /api/ui/oauth/callback.
func (s *server) oauthStart(accountID, authorizeURL, clientID, scope, redirectURI string) (string, error) {
	return s.oauthStartExtra(accountID, "", authorizeURL, clientID, scope, redirectURI, nil)
}

func (s *server) oauthStartExtra(accountID, profileID, authorizeURL, clientID, scope, redirectURI string, extra map[string]string) (string, error) {
	if authorizeURL == "" || clientID == "" {
		return "", errors.New("для OAuth нужны authorize URL и client_id провайдера")
	}
	verifier, challenge := pkcePair()
	state := randomToken(24)
	s.oauthMu.Lock()
	s.oauth[state] = &oauthPending{accountID: accountID, verifier: verifier, redirect: redirectURI, profileID: profileID, created: time.Now()}
	s.oauthMu.Unlock()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	for k, v := range extra {
		q.Set(k, v)
	}
	return authorizeURL + "?" + q.Encode(), nil
}

func (s *server) oauthCallback(code, state, redirectURI string) error {
	s.oauthMu.Lock()
	pend, ok := s.oauth[state]
	delete(s.oauth, state)
	s.oauthMu.Unlock()
	if !ok || time.Since(pend.created) > 15*time.Minute {
		return errors.New("OAuth-сессия истекла, начни заново")
	}
	var acc *Account
	err := s.vault.withData(false, func(d *vaultData) error {
		for i := range d.Accounts {
			if d.Accounts[i].ID == pend.accountID {
				cp := d.Accounts[i]
				acc = &cp
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if acc == nil {
		return errors.New("аккаунт не найден")
	}
	if redirectURI == "" {
		redirectURI = pend.redirect
	}
	// Claude отдаёт код вида code#state
	if i := strings.Index(code, "#"); i >= 0 {
		code = code[:i]
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {acc.ClientID},
		"code_verifier": {pend.verifier},
	}
	if p := oauthProfileByID(pend.profileID); p != nil && p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}
	tok, err := s.tokenRequest(acc.ProxyURL, acc.TokenURL, form)
	if err != nil {
		return err
	}
	return s.saveTokens(acc.ID, tok)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (s *server) tokenRequest(proxyURL, tokenURL string, form url.Values) (*tokenResponse, error) {
	if tokenURL == "" {
		return nil, errors.New("у аккаунта не задан token URL")
	}
	cl, cerr := s.clientFor(proxyURL)
	if cerr != nil {
		return nil, cerr
	}
	resp, err := cl.PostForm(tokenURL, form)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var tok tokenResponse
	if json.Unmarshal(data, &tok) != nil || tok.AccessToken == "" {
		return nil, errors.New("token endpoint не вернул access_token")
	}
	return &tok, nil
}

func (s *server) saveTokens(accountID string, tok *tokenResponse) error {
	return s.vault.withData(true, func(d *vaultData) error {
		for i := range d.Accounts {
			if d.Accounts[i].ID == accountID {
				d.Accounts[i].Secret = tok.AccessToken
				if tok.RefreshToken != "" {
					d.Accounts[i].Refresh = tok.RefreshToken
				}
				if tok.ExpiresIn > 0 {
					d.Accounts[i].ExpiresAt = time.Now().Unix() + tok.ExpiresIn
				}
				return nil
			}
		}
		return errors.New("аккаунт не найден")
	})
}

// refreshAccountIfNeeded обновляет истёкший OAuth-токен, возвращает свежий.
func (s *server) refreshAccountIfNeeded(accountID string) (string, error) {
	var acc *Account
	err := s.vault.withData(false, func(d *vaultData) error {
		for i := range d.Accounts {
			if d.Accounts[i].ID == accountID {
				cp := d.Accounts[i]
				acc = &cp
			}
		}
		return nil
	})
	if err != nil || acc == nil {
		return "", err
	}
	if acc.Type != "oauth" || acc.Refresh == "" || acc.ExpiresAt == 0 ||
		time.Now().Unix() < acc.ExpiresAt-60 {
		return acc.Secret, nil
	}
	tok, err := s.tokenRequest(acc.ProxyURL, acc.TokenURL, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {acc.Refresh},
		"client_id":     {acc.ClientID},
	})
	if err != nil {
		return acc.Secret, err
	}
	if err := s.saveTokens(acc.ID, tok); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

var _ = http.MethodGet

// ---------- device flow (GitHub Copilot, Qwen, Kimi) ----------

func (s *server) deviceStart(acc *Account, prof *oauthProfile) (map[string]any, error) {
	form := url.Values{"client_id": {acc.ClientID}}
	if acc.Scope != "" {
		form.Set("scope", acc.Scope)
	}
	req, _ := http.NewRequest(http.MethodPost, prof.DeviceURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	cl, cerr := s.clientFor(acc.ProxyURL)
	if cerr != nil {
		return nil, cerr
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		VerificationURL string `json:"verification_url"`
		Interval        int    `json:"interval"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(data, &dc) != nil || dc.DeviceCode == "" {
		return nil, fmt.Errorf("device endpoint: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	id := randomToken(16)
	s.oauthMu.Lock()
	if s.device == nil {
		s.device = map[string]*devicePending{}
	}
	s.device[id] = &devicePending{accountID: acc.ID, deviceCode: dc.DeviceCode,
		profileID: prof.ID, created: time.Now()}
	s.oauthMu.Unlock()
	verify := dc.VerificationURI
	if verify == "" {
		verify = dc.VerificationURL
	}
	return map[string]any{"device_id": id, "user_code": dc.UserCode,
		"verification_uri": verify, "interval": dc.Interval}, nil
}

func (s *server) devicePoll(id string) (bool, error) {
	s.oauthMu.Lock()
	pend, ok := s.device[id]
	s.oauthMu.Unlock()
	if !ok || time.Since(pend.created) > 15*time.Minute {
		return false, errors.New("device-сессия истекла, начни заново")
	}
	var acc *Account
	s.vault.withData(false, func(d *vaultData) error {
		for i := range d.Accounts {
			if d.Accounts[i].ID == pend.accountID {
				cp := d.Accounts[i]
				acc = &cp
			}
		}
		return nil
	})
	if acc == nil {
		return false, errors.New("аккаунт не найден")
	}
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {pend.deviceCode},
		"client_id":   {acc.ClientID},
	}
	tok, err := s.tokenRequest(acc.ProxyURL, acc.TokenURL, form)
	if err != nil {
		if strings.Contains(err.Error(), "authorization_pending") ||
			strings.Contains(err.Error(), "slow_down") {
			return false, nil // ещё ждём пользователя
		}
		return false, err
	}
	if err := s.saveTokens(acc.ID, tok); err != nil {
		return false, err
	}
	s.oauthMu.Lock()
	delete(s.device, id)
	s.oauthMu.Unlock()
	return true, nil
}

// loopbackListener: Codex/Grok требуют redirect на фиксированный
// localhost-порт; поднимаем временный слушатель на время входа.
func (s *server) loopbackListener(port int, path string) {
	mux := http.NewServeMux()
	mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		err := s.oauthCallback(r.URL.Query().Get("code"), r.URL.Query().Get("state"), "")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err != nil {
			io.WriteString(w, "<p>OAuth не удался: "+err.Error()+"</p>")
			return
		}
		io.WriteString(w, "<p>Подписка подключена, можно закрыть вкладку и вернуться в панель роутера.</p>")
	})
	srv := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", port), Handler: mux}
	go func() {
		_ = srv.ListenAndServe()
	}()
	go func() {
		time.Sleep(15 * time.Minute)
		srv.Close()
	}()
}
