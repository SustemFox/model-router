package main

// «Белый IP» для серого: публичный доступ к роутеру через туннели.
// Cloudflare Quick Tunnel и ngrok запускаются внешними бинарниками
// (cloudflared / ngrok рядом с роутером или в PATH), Tailscale —
// через установленный клиент. Открывать роутер наружу можно только
// с ключом доступа к API, иначе любой потратит баланс владельца.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type tunnelState struct {
	Kind    string `json:"kind"`
	Running bool   `json:"running"`
	URL     string `json:"url,omitempty"`
	Note    string `json:"note,omitempty"`
}

type tunnelManager struct {
	mu    sync.Mutex
	procs map[string]*exec.Cmd
	state map[string]*tunnelState
}

func newTunnelManager() *tunnelManager {
	return &tunnelManager{procs: map[string]*exec.Cmd{}, state: map[string]*tunnelState{}}
}

func findBinary(name string) (string, error) {
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(cand); err == nil {
			return cand, nil
		}
		if _, err := os.Stat(cand + ".exe"); err == nil {
			return cand + ".exe", nil
		}
	}
	return exec.LookPath(name)
}

var urlRe = regexp.MustCompile(`https://[a-zA-Z0-9.-]+\.(trycloudflare\.com|ngrok-free\.app|ngrok\.io|ngrok\.app)`)

func (t *tunnelManager) start(kind, localAddr, ngrokToken string) (*tunnelState, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st, ok := t.state[kind]; ok && st.Running {
		return st, nil
	}
	port := localAddr
	if i := strings.LastIndex(localAddr, ":"); i >= 0 {
		port = localAddr[i+1:]
	}
	var cmd *exec.Cmd
	switch kind {
	case "cloudflare":
		bin, err := findBinary("cloudflared")
		if err != nil {
			return nil, errors.New("cloudflared не найден: положи cloudflared рядом с роутером или установи в PATH (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)")
		}
		cmd = exec.Command(bin, "tunnel", "--url", "http://127.0.0.1:"+port)
	case "ngrok":
		bin, err := findBinary("ngrok")
		if err != nil {
			return nil, errors.New("ngrok не найден: положи ngrok рядом с роутером или установи в PATH (https://ngrok.com/download)")
		}
		if ngrokToken == "" {
			return nil, errors.New("нет токена ngrok: сохрани его в хранилище в разделе «Доступ снаружи»")
		}
		cmd = exec.Command(bin, "http", port, "--log=stdout")
		cmd.Env = append(os.Environ(), "NGROK_AUTHTOKEN="+ngrokToken)
	case "tailscale":
		bin, err := findBinary("tailscale")
		if err != nil {
			return nil, errors.New("tailscale не установлен: поставь клиент с https://tailscale.com/download, выполни tailscale up, затем здесь включи Funnel")
		}
		cmd = exec.Command(bin, "funnel", port)
	default:
		return nil, fmt.Errorf("неизвестный туннель %q", kind)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	st := &tunnelState{Kind: kind, Running: true}
	if kind == "cloudflare" {
		st.Note = "адрес Quick Tunnel меняется при каждом перезапуске"
	}
	t.procs[kind] = cmd
	t.state[kind] = st
	scan := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if m := urlRe.FindString(line); m != "" {
				t.mu.Lock()
				st.URL = m
				t.mu.Unlock()
			}
			if strings.Contains(line, "https://") && kind == "tailscale" {
				for _, f := range strings.Fields(line) {
					if strings.HasPrefix(f, "https://") {
						t.mu.Lock()
						st.URL = strings.TrimRight(f, "/")
						t.mu.Unlock()
					}
				}
			}
		}
	}
	go scan(stderr)
	go scan(stdout)
	go func() {
		cmd.Wait()
		t.mu.Lock()
		st.Running = false
		delete(t.procs, kind)
		t.mu.Unlock()
	}()
	// ждём адрес до 20 секунд
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		t.mu.Lock()
		url, running := st.URL, st.Running
		t.mu.Unlock()
		if url != "" || !running {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	return st, nil
}

func (t *tunnelManager) stop(kind string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cmd, ok := t.procs[kind]; ok && cmd.Process != nil {
		cmd.Process.Kill()
		delete(t.procs, kind)
	}
	if st, ok := t.state[kind]; ok {
		st.Running = false
		st.URL = ""
	}
	if kind == "tailscale" {
		if bin, err := findBinary("tailscale"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			exec.CommandContext(ctx, bin, "funnel", "off").Run()
		}
	}
	return nil
}

func (t *tunnelManager) anyRunning() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, st := range t.state {
		if st.Running {
			return true
		}
	}
	return false
}

func (t *tunnelManager) status() []tunnelState {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []tunnelState{}
	for _, kind := range []string{"cloudflare", "ngrok", "tailscale"} {
		if st, ok := t.state[kind]; ok {
			out = append(out, *st)
		} else {
			out = append(out, tunnelState{Kind: kind})
		}
	}
	return out
}

func tailscaleStatus() string {
	bin, err := findBinary("tailscale")
	if err != nil {
		return "tailscale не установлен"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "status", "--json").Output()
	if err != nil {
		return "tailscale установлен, но не подключён (выполни tailscale up)"
	}
	if strings.Contains(string(out), `"BackendState":"Running"`) {
		return "tailscale подключён"
	}
	return "tailscale установлен, состояние: проверь tailscale status"
}
