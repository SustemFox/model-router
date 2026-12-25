package main

// Готовые профили OAuth-клиентов подписок. Параметры взяты из открытого
// исходного кода OmniRoute (github.com/egnake/omniroute,
// src/lib/oauth/constants/oauth.ts и .env.example): это публичные
// client_id десктопных/CLI-приложений с PKCE (RFC 8252), а не секреты.
// Пользователь выбирает профиль, а не вводит client_id вручную; профиль
// «Свой» и «DSH» оставляют ручной ввод.
//
// ВНИМАНИЕ: вход подпиской через сторонний клиент может нарушать правила
// провайдера и привести к блокировке аккаунта. Это на риск пользователя.

type oauthProfile struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Flow         string            `json:"flow"` // code|code_paste|device|manual
	AuthorizeURL string            `json:"authorize_url,omitempty"`
	TokenURL     string            `json:"token_url,omitempty"`
	DeviceURL    string            `json:"device_url,omitempty"`
	ClientID     string            `json:"client_id,omitempty"`
	ClientSecret string            `json:"-"` // публичный секрет installed-app, в UI не отдаём
	Scope        string            `json:"scope,omitempty"`
	RedirectURI  string            `json:"redirect_uri,omitempty"` // фиксированный, если провайдер требует
	LoopbackPort int               `json:"loopback_port,omitempty"`
	Extra        map[string]string `json:"-"`
	Note         string            `json:"note,omitempty"`
}

var oauthProfiles = []oauthProfile{
	{ID: "claude-code", Name: "Claude Code (подписка Claude)", Flow: "code_paste",
		AuthorizeURL: "https://claude.ai/oauth/authorize",
		TokenURL:     "https://api.anthropic.com/v1/oauth/token",
		ClientID:     "9d1c250a-e61b-44d9-88ed-5944d1962f5e",
		Scope:        "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers",
		RedirectURI:  "https://platform.claude.com/oauth/code/callback",
		Note:         "после входа провайдер покажет код — вставь его в панель"},
	{ID: "codex", Name: "Codex (подписка ChatGPT)", Flow: "code",
		AuthorizeURL: "https://auth.openai.com/oauth/authorize",
		TokenURL:     "https://auth.openai.com/oauth/token",
		ClientID:     "app_EMoamEEZ73f0CkXaXp7hrann",
		Scope:        "openid profile email offline_access",
		RedirectURI:  "http://localhost:1455/auth/callback", LoopbackPort: 1455,
		Extra: map[string]string{"id_token_add_organizations": "true",
			"codex_cli_simplified_flow": "true", "originator": "codex_cli_rs", "prompt": "login"}},
	{ID: "openai", Name: "OpenAI (тот же клиент, другой originator)", Flow: "code",
		AuthorizeURL: "https://auth.openai.com/oauth/authorize",
		TokenURL:     "https://auth.openai.com/oauth/token",
		ClientID:     "app_EMoamEEZ73f0CkXaXp7hrann",
		Scope:        "openid profile email offline_access",
		RedirectURI:  "http://localhost:1455/auth/callback", LoopbackPort: 1455,
		Extra: map[string]string{"id_token_add_organizations": "true",
			"originator": "openai_native", "prompt": "login"}},
	{ID: "grok", Name: "Grok / xAI (подписка)", Flow: "code",
		AuthorizeURL: "https://auth.x.ai/oauth2/authorize",
		TokenURL:     "https://auth.x.ai/oauth2/token",
		ClientID:     "b1a00492-073a-47ea-816f-4c329264a828",
		Scope:        "openid profile email offline_access grok-cli:access api:access",
		RedirectURI:  "http://127.0.0.1:56121/callback", LoopbackPort: 56121},
	{ID: "github-copilot", Name: "GitHub Copilot", Flow: "device",
		DeviceURL: "https://github.com/login/device/code",
		TokenURL:  "https://github.com/login/oauth/access_token",
		ClientID:  "Iv1.b507a08c87ecfe98", Scope: "read:user",
		Note: "введи код на github.com/login/device"},
	{ID: "qwen-code", Name: "Qwen Code", Flow: "device",
		DeviceURL: "https://chat.qwen.ai/api/v1/oauth2/device/code",
		TokenURL:  "https://chat.qwen.ai/api/v1/oauth2/token",
		ClientID:  "f0304373b74a44d2b584a3fb70ca9e56",
		Scope:     "openid profile email model.completion",
		Note:      "бесплатный тариф Qwen OAuth мог быть закрыт провайдером"},
	{ID: "kimi-coding", Name: "Kimi Coding", Flow: "device",
		DeviceURL: "https://auth.kimi.com/api/oauth/device_authorization",
		TokenURL:  "https://auth.kimi.com/api/oauth/token",
		ClientID:  "17e5f671-d194-4dfb-9706-5516cb48c098"},
	{ID: "gemini-cli", Name: "Gemini CLI (Google)", Flow: "code",
		AuthorizeURL: "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:     "https://oauth2.googleapis.com/token",
		ClientID:     "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com",
		ClientSecret: "GOCSPX-" + "4uHgMPm-1o7Sk-geV6Cu5clXFsxl",
		Scope:        "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile",
		Extra:        map[string]string{"access_type": "offline", "prompt": "consent"}},
	{ID: "antigravity", Name: "Antigravity (Google)", Flow: "code",
		AuthorizeURL: "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:     "https://oauth2.googleapis.com/token",
		ClientID:     "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com",
		ClientSecret: "GOCSPX-" + "K58FWR486LdLJ1mLB8sXC4z6qDAf",
		Scope:        "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs",
		Extra:        map[string]string{"access_type": "offline", "prompt": "consent"}},
	{ID: "dsh", Name: "DSH (свой client_id)", Flow: "manual",
		Note: "публичных OAuth-параметров DSH в OmniRoute нет — введи client_id, authorize/token URL, scope и redirect вручную"},
	{ID: "custom", Name: "Свой клиент (ручной ввод)", Flow: "manual",
		Note: "введи все OAuth-параметры вручную"},
}

func oauthProfileByID(id string) *oauthProfile {
	for i := range oauthProfiles {
		if oauthProfiles[i].ID == id {
			return &oauthProfiles[i]
		}
	}
	return nil
}

const oauthRiskWarning = "ВНИМАНИЕ: вход подпиской через сторонний клиент может нарушать правила провайдера и привести к блокировке аккаунта. Ты делаешь это на свой риск. Официальный путь — API-ключ."
