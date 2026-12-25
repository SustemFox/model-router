package main

// Зашифрованное хранилище аккаунтов и ключей.
//
// Криптография (сильнейший практичный набор):
//   - вывод ключа из мастер-пароля: Argon2id, память 64 МиБ, 3 итерации,
//     параллелизм по ядрам (параметры OWASP), соль 16 байт;
//   - шифрование: XChaCha20-Poly1305, случайный nonce на каждое сохранение,
//     Poly1305 проверяет целостность;
//   - ключ хранилища случайный и дополнительно обёрнут постквантовым
//     ML-KEM-1024: общий секрет ML-KEM смешивается с ключом от пароля.
// Честно: «квантового хэша», который шифрует, не существует — хэш
// односторонний. ML-KEM защищает обёртку ключа от будущего квантового
// взлома асимметричной части; от слабого мастер-пароля он не спасает,
// тут работают Argon2id и длинная парольная фраза.

import (
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Параметры Argon2id по OWASP.
const (
	argonMemoryKiB = 64 * 1024 // 64 МиБ
	argonTime      = 3
)

func argonThreads() uint8 {
	n := runtime.NumCPU()
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return uint8(n)
}

// CryptoInfo — что реально используется, для UI и README без маркетинга.
func CryptoInfo() map[string]any {
	return map[string]any{
		"kdf":        "Argon2id",
		"kdf_params": fmt.Sprintf("память %d МиБ, итераций %d, параллелизм %d", argonMemoryKiB/1024, argonTime, argonThreads()),
		"cipher":     "XChaCha20-Poly1305",
		"pq_wrap":    "ML-KEM-1024 (постквантовая обёртка ключа хранилища)",
		"note":       "хэш не шифрует; стойкость дают длинная парольная фраза, медленный Argon2id и 256-битный ключ",
	}
}

type Account struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Preset   string `json:"preset"` // openai|anthropic|xai|gemini|deepseek|glm|plusvibe|custom
	Type     string `json:"type"`   // api_key|oauth|session_token
	Kind     string `json:"kind"`   // openai|anthropic|gemini — формат API
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	Level    string `json:"level"`
	Secret   string `json:"secret,omitempty"` // ключ API или access token
	Refresh  string `json:"refresh,omitempty"`
	TokenURL string `json:"token_url,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	// профиль OAuth-клиента: claude-code|codex|grok|dsh|custom|...
	ClientProfile string  `json:"client_profile,omitempty"`
	AuthorizeURL  string  `json:"authorize_url,omitempty"`
	Scope         string  `json:"scope,omitempty"`
	RedirectURI   string  `json:"redirect_uri,omitempty"`
	ProxyURL      string  `json:"proxy_url,omitempty"` // с паролем, только в зашифрованном хранилище
	ExpiresAt     int64   `json:"expires_at,omitempty"`
	PriceIn       float64 `json:"price_in_per_1m"`
	PriceOut      float64 `json:"price_out_per_1m"`
	Enabled       bool    `json:"enabled"`
}

func (a Account) toProvider() Provider {
	return Provider{Name: a.Name, BaseURL: a.BaseURL, APIKey: a.Secret, Model: a.Model,
		Level: a.Level, PriceInPer1M: a.PriceIn, PriceOutPer1M: a.PriceOut,
		Kind: a.Kind, AccountID: a.ID, ProxyURL: a.ProxyURL}
}

// публичное представление аккаунта: секрет никогда не отдаётся в UI
func (a Account) public() map[string]any {
	masked := ""
	if a.Secret != "" {
		masked = "••••••"
	}
	return map[string]any{"id": a.ID, "name": a.Name, "preset": a.Preset, "type": a.Type,
		"kind": a.Kind, "base_url": a.BaseURL, "model": a.Model, "level": a.Level,
		"secret_masked": masked, "has_refresh": a.Refresh != "", "expires_at": a.ExpiresAt,
		"price_in_per_1m": a.PriceIn, "price_out_per_1m": a.PriceOut, "enabled": a.Enabled,
		"client_profile": a.ClientProfile, "client_id": a.ClientID,
		"authorize_url": a.AuthorizeURL, "token_url": a.TokenURL, "scope": a.Scope,
		"redirect_uri": a.RedirectURI,
		"proxy":        maskProxy(a.ProxyURL), "proxy_set": a.ProxyURL != ""}
}

type vaultData struct {
	Accounts    []Account `json:"accounts"`
	RouterKey   string    `json:"router_key,omitempty"` // ключ доступа к самому роутеру
	NgrokToken  string    `json:"ngrok_token,omitempty"`
	IdleLockMin int       `json:"idle_lock_min"`
}

type vaultEnvelope struct {
	Version     int    `json:"version"`
	KDF         string `json:"kdf"`
	ArgonMemory uint32 `json:"argon_memory_kib"`
	ArgonTime   uint32 `json:"argon_time"`
	ArgonThread uint8  `json:"argon_threads"`
	Cipher      string `json:"cipher"`
	Salt        string `json:"salt"`
	// ML-KEM-1024: seed ключа декапсуляции зашифрован ключом от пароля,
	// капсула и обёрнутый ключ хранилища — рядом.
	MLKEMSeedNonce  string `json:"mlkem_seed_nonce"`
	MLKEMSeedCT     string `json:"mlkem_seed_ciphertext"`
	MLKEMCapsule    string `json:"mlkem_capsule"`
	WrappedKeyNonce string `json:"wrapped_key_nonce"`
	WrappedKey      string `json:"wrapped_key"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
}

type Vault struct {
	mu       sync.Mutex
	path     string
	data     *vaultData // nil = заблокировано
	password string
	lastUse  time.Time
}

func newVault(path string) *Vault {
	if path == "" {
		path = "vault.json"
	}
	return &Vault{path: path}
}

func (v *Vault) exists() bool {
	_, err := os.Stat(v.path)
	return err == nil
}

func b64(b []byte) string            { return base64.StdEncoding.EncodeToString(b) }
func unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func seal(key, plain []byte) (nonce, ct []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, plain, nil), nil
}

func open(key, nonce, ct []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, nil)
}

func encryptVault(password string, data *vaultData) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	threads := argonThreads()
	kek := argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, threads, 32)

	// случайный ключ хранилища
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return nil, err
	}
	// постквантовая обёртка ML-KEM-1024
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	shared, capsule := dk.EncapsulationKey().Encapsulate()
	wrapKey, err := hkdf.Key(sha256.New, append(append([]byte{}, kek...), shared...),
		salt, "model-router vault wrap v2", 32)
	if err != nil {
		return nil, err
	}
	seedNonce, seedCT, err := seal(kek, dk.Bytes())
	if err != nil {
		return nil, err
	}
	wkNonce, wrapped, err := seal(wrapKey, dataKey)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	nonce, ct, err := seal(dataKey, plain)
	if err != nil {
		return nil, err
	}
	env := vaultEnvelope{Version: 2, KDF: "Argon2id", ArgonMemory: argonMemoryKiB,
		ArgonTime: argonTime, ArgonThread: threads, Cipher: "XChaCha20-Poly1305",
		Salt: b64(salt), MLKEMSeedNonce: b64(seedNonce), MLKEMSeedCT: b64(seedCT),
		MLKEMCapsule: b64(capsule), WrappedKeyNonce: b64(wkNonce), WrappedKey: b64(wrapped),
		Nonce: b64(nonce), Ciphertext: b64(ct)}
	return json.MarshalIndent(env, "", "  ")
}

func decryptVault(password string, raw []byte) (*vaultData, error) {
	var env vaultEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("файл хранилища повреждён: %w", err)
	}
	salt, err := unb64(env.Salt)
	if err != nil {
		return nil, err
	}
	mem, tm, th := env.ArgonMemory, env.ArgonTime, env.ArgonThread
	if mem == 0 {
		mem = argonMemoryKiB
	}
	if tm == 0 {
		tm = argonTime
	}
	if th == 0 {
		th = argonThreads()
	}
	kek := argon2.IDKey([]byte(password), salt, tm, mem, th, 32)
	seedNonce, err := unb64(env.MLKEMSeedNonce)
	if err != nil {
		return nil, err
	}
	seedCT, err := unb64(env.MLKEMSeedCT)
	if err != nil {
		return nil, err
	}
	seed, err := open(kek, seedNonce, seedCT)
	if err != nil {
		return nil, errors.New("неверный мастер-пароль")
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, err
	}
	capsule, err := unb64(env.MLKEMCapsule)
	if err != nil {
		return nil, err
	}
	shared, err := dk.Decapsulate(capsule)
	if err != nil {
		return nil, err
	}
	wrapKey, err := hkdf.Key(sha256.New, append(append([]byte{}, kek...), shared...),
		salt, "model-router vault wrap v2", 32)
	if err != nil {
		return nil, err
	}
	wkNonce, err := unb64(env.WrappedKeyNonce)
	if err != nil {
		return nil, err
	}
	wrapped, err := unb64(env.WrappedKey)
	if err != nil {
		return nil, err
	}
	dataKey, err := open(wrapKey, wkNonce, wrapped)
	if err != nil {
		return nil, errors.New("неверный мастер-пароль или повреждённое хранилище")
	}
	nonce, err := unb64(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := unb64(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	plain, err := open(dataKey, nonce, ct)
	if err != nil {
		return nil, errors.New("целостность хранилища нарушена")
	}
	var data vaultData
	if err := json.Unmarshal(plain, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

func (v *Vault) create(password string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.exists() {
		return errors.New("хранилище уже существует")
	}
	if len(password) < 8 {
		return errors.New("мастер-пароль минимум 8 символов, лучше длинная фраза")
	}
	v.data = &vaultData{IdleLockMin: 30}
	v.password = password
	v.lastUse = time.Now()
	return v.saveLocked()
}

func (v *Vault) unlock(password string) error {
	raw, err := os.ReadFile(v.path)
	if err != nil {
		return err
	}
	data, err := decryptVault(password, raw)
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.data = data
	v.password = password
	v.lastUse = time.Now()
	return nil
}

func (v *Vault) lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.data = nil
	v.password = ""
}

func (v *Vault) unlocked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checkIdleLocked()
	return v.data != nil
}

func (v *Vault) checkIdleLocked() {
	if v.data != nil && v.data.IdleLockMin > 0 &&
		time.Since(v.lastUse) > time.Duration(v.data.IdleLockMin)*time.Minute {
		v.data = nil
		v.password = ""
	}
}

// withData выполняет fn над разблокированными данными; save=true — сохранить после.
func (v *Vault) withData(save bool, fn func(*vaultData) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checkIdleLocked()
	if v.data == nil {
		return errors.New("хранилище заблокировано: разблокируй в панели /ui")
	}
	v.lastUse = time.Now()
	if err := fn(v.data); err != nil {
		return err
	}
	if save {
		return v.saveLocked()
	}
	return nil
}

func (v *Vault) saveLocked() error {
	raw, err := encryptVault(v.password, v.data)
	if err != nil {
		return err
	}
	tmp := v.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, v.path)
}

func (v *Vault) changePassword(old, newPw string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.checkIdleLocked()
	if v.data == nil {
		return errors.New("хранилище заблокировано")
	}
	if old != v.password {
		return errors.New("неверный текущий пароль")
	}
	if len(newPw) < 8 {
		return errors.New("мастер-пароль минимум 8 символов")
	}
	v.password = newPw
	return v.saveLocked()
}

func (v *Vault) export() ([]byte, error) {
	return os.ReadFile(v.path)
}

func (v *Vault) importVault(raw []byte, password string) error {
	data, err := decryptVault(password, raw) // проверяем, что пароль подходит
	if err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if err := os.WriteFile(v.path, raw, 0o600); err != nil {
		return err
	}
	v.data = data
	v.password = password
	v.lastUse = time.Now()
	return nil
}

func randomToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
