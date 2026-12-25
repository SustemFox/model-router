package main

// Прокси для каждого аккаунта/подписки отдельно: http, https, socks5.
// Полный URL с паролем хранится только в зашифрованном хранилище;
// в UI отдаётся только схема и хост без логина/пароля.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// clientFor возвращает HTTP-клиент через прокси аккаунта или обычный.
func (s *server) clientFor(proxyURL string) (*http.Client, error) {
	if strings.TrimSpace(proxyURL) == "" {
		return s.client, nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("неверный адрес прокси: %q (нужен вид socks5://логин:пароль@хост:порт или http://хост:порт)", maskProxy(proxyURL))
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
	case "socks5", "socks5h":
		tr.DialContext = socks5Dialer(u)
	default:
		return nil, fmt.Errorf("прокси %s: поддерживаются http, https и socks5", u.Scheme)
	}
	return &http.Client{Transport: tr}, nil
}

func maskProxy(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "•••"
	}
	return u.Scheme + "://" + u.Host
}

func socks5Dialer(u *url.URL) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: 15 * time.Second}
		conn, err := d.DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return nil, fmt.Errorf("прокси %s недоступен: %w", maskProxy(u.String()), err)
		}
		fail := func(err error) (net.Conn, error) {
			conn.Close()
			return nil, fmt.Errorf("прокси %s: %w", maskProxy(u.String()), err)
		}
		conn.SetDeadline(time.Now().Add(15 * time.Second))
		// greeting: no-auth + username/password
		if _, err := conn.Write([]byte{5, 2, 0, 2}); err != nil {
			return fail(err)
		}
		buf := make([]byte, 2)
		if _, err := readFull(conn, buf); err != nil {
			return fail(err)
		}
		if buf[0] != 5 {
			return fail(errors.New("не SOCKS5"))
		}
		if buf[1] == 2 {
			user, pass := "", ""
			if u.User != nil {
				user = u.User.Username()
				pass, _ = u.User.Password()
			}
			msg := []byte{1, byte(len(user))}
			msg = append(msg, user...)
			msg = append(msg, byte(len(pass)))
			msg = append(msg, pass...)
			if _, err := conn.Write(msg); err != nil {
				return fail(err)
			}
			if _, err := readFull(conn, buf); err != nil {
				return fail(err)
			}
			if buf[1] != 0 {
				return fail(errors.New("неверный логин или пароль прокси"))
			}
		} else if buf[1] != 0 {
			return fail(errors.New("прокси требует неподдерживаемую аутентификацию"))
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return fail(err)
		}
		port, _ := strconv.Atoi(portStr)
		req := []byte{5, 1, 0}
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				req = append(req, 1)
				req = append(req, ip4...)
			} else {
				req = append(req, 4)
				req = append(req, ip.To16()...)
			}
		} else {
			req = append(req, 3, byte(len(host)))
			req = append(req, host...)
		}
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(port))
		req = append(req, pb[:]...)
		if _, err := conn.Write(req); err != nil {
			return fail(err)
		}
		head := make([]byte, 4)
		if _, err := readFull(conn, head); err != nil {
			return fail(err)
		}
		if head[1] != 0 {
			return fail(fmt.Errorf("SOCKS5 отказал, код %d", head[1]))
		}
		// пропускаем bound address
		var skip int
		switch head[3] {
		case 1:
			skip = 4
		case 4:
			skip = 16
		case 3:
			lb := make([]byte, 1)
			if _, err := readFull(conn, lb); err != nil {
				return fail(err)
			}
			skip = int(lb[0])
		}
		if _, err := readFull(conn, make([]byte, skip+2)); err != nil {
			return fail(err)
		}
		conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// checkProxy проверяет прокси запросом к тестовому адресу через него.
func (s *server) checkProxy(proxyURL, testURL string) (string, error) {
	client, err := s.clientFor(proxyURL)
	if err != nil {
		return "", err
	}
	if testURL == "" {
		testURL = "https://api.ipify.org?format=json"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, testURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("прокси %s не работает: %w", maskProxy(proxyURL), err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 256)
	n, _ := resp.Body.Read(buf)
	return fmt.Sprintf("HTTP %d, ответ: %s", resp.StatusCode, strings.TrimSpace(string(buf[:n]))), nil
}
