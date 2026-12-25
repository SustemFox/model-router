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
	created   time.Time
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
	if authorizeURL == "" || clientID == "" {
		return "", errors.New("для OAuth нужны authorize URL и client_id провайдера")
	}
	verifier, challenge := pkcePair()
	state := randomToken(24)
	s.oauthMu.Lock()
	s.oauth[state] = &oauthPending{accountID: accountID, verifier: verifier, created: time.Now()}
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
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"client_id":     {acc.ClientID},
		"code_verifier": {pend.verifier},
	}
	tok, err := s.tokenRequest(acc.TokenURL, form)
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

func (s *server) tokenRequest(tokenURL string, form url.Values) (*tokenResponse, error) {
	if tokenURL == "" {
		return nil, errors.New("у аккаунта не задан token URL")
	}
	resp, err := s.client.PostForm(tokenURL, form)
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
	tok, err := s.tokenRequest(acc.TokenURL, url.Values{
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
