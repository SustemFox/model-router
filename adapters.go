package main

// Адаптеры не-OpenAI форматов: Anthropic Messages API и Google Gemini.
// OpenAI, xAI Grok, DeepSeek, GLM, plusvibe и произвольные провайдеры
// ходят по OpenAI-совместимому /chat/completions без адаптера.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func splitSystem(req *chatRequest) (string, []map[string]any) {
	var system []string
	var msgs []map[string]any
	for _, m := range req.Messages {
		if m["role"] == "system" {
			system = append(system, messageText(m))
		} else {
			msgs = append(msgs, m)
		}
	}
	return strings.Join(system, "\n"), msgs
}

func openAIResponse(w http.ResponseWriter, model, content string, u usage) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-router", "object": "chat.completion", "created": time.Now().Unix(),
		"model": model,
		"choices": []map[string]any{{"index": 0, "finish_reason": "stop",
			"message": map[string]any{"role": "assistant", "content": content}}},
		"usage": map[string]int{"prompt_tokens": u.PromptTokens,
			"completion_tokens": u.CompletionTokens, "total_tokens": u.PromptTokens + u.CompletionTokens},
	})
}

func streamChunk(w http.ResponseWriter, flusher http.Flusher, model, delta string, done bool, u *usage) {
	choice := map[string]any{"index": 0, "delta": map[string]any{"content": delta}}
	if done {
		choice["finish_reason"] = "stop"
	}
	chunk := map[string]any{"id": "chatcmpl-router", "object": "chat.completion.chunk",
		"created": time.Now().Unix(), "model": model, "choices": []map[string]any{choice}}
	if u != nil {
		chunk["usage"] = map[string]int{"prompt_tokens": u.PromptTokens,
			"completion_tokens": u.CompletionTokens, "total_tokens": u.PromptTokens + u.CompletionTokens}
	}
	data, _ := json.Marshal(chunk)
	fmt.Fprintf(w, "data: %s\n\n", data)
	if done {
		io.WriteString(w, "data: [DONE]\n\n")
	}
	if flusher != nil {
		flusher.Flush()
	}
}

func maxTokensOf(req *chatRequest, def int) int {
	if v, ok := req.raw["max_tokens"].(float64); ok && v > 0 {
		return int(v)
	}
	return def
}

// --- Anthropic ---

func (s *server) tryAnthropic(w http.ResponseWriter, r *http.Request, p Provider, req *chatRequest) (bool, usage, string) {
	system, msgs := splitSystem(req)
	var amsgs []map[string]any
	for _, m := range msgs {
		role, _ := m["role"].(string)
		if role != "assistant" {
			role = "user"
		}
		amsgs = append(amsgs, map[string]any{"role": role, "content": messageText(m)})
	}
	payload := map[string]any{"model": p.Model, "max_tokens": maxTokensOf(req, 4096),
		"messages": amsgs, "stream": req.Stream}
	if system != "" {
		payload["system"] = system
	}
	body, _ := json.Marshal(payload)
	url := strings.TrimRight(p.BaseURL, "/") + "/v1/messages"
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, usage{}, err.Error()
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if k := p.key(); k != "" {
		// API-ключ Anthropic — x-api-key; OAuth-токен подписки — Bearer.
		// Никаких поддельных заголовков официальных приложений не ставим.
		if strings.HasPrefix(k, "sk-ant-api") {
			httpReq.Header.Set("x-api-key", k)
		} else {
			httpReq.Header.Set("Authorization", "Bearer "+k)
		}
	}
	cl, cerr := s.clientFor(p.ProxyURL)
	if cerr != nil {
		return false, usage{}, cerr.Error()
	}
	resp, err := cl.Do(httpReq)
	if err != nil {
		return false, usage{}, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return false, usage{}, fmt.Sprintf("%s: HTTP %d: %s", p.Name, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if !req.Stream {
		data, _ := io.ReadAll(resp.Body)
		var parsed struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(data, &parsed) != nil {
			return false, usage{}, p.Name + ": не разобрал ответ Anthropic"
		}
		var sb strings.Builder
		for _, c := range parsed.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		u := usage{parsed.Usage.InputTokens, parsed.Usage.OutputTokens}
		openAIResponse(w, p.Model, sb.String(), u)
		return true, u, ""
	}
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	var u usage
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var ev struct {
			Type  string `json:"type"`
			Delta struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
			Message struct {
				Usage struct {
					InputTokens int `json:"input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			Usage struct {
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "message_start":
			u.PromptTokens = ev.Message.Usage.InputTokens
		case "content_block_delta":
			if ev.Delta.Text != "" {
				streamChunk(w, flusher, p.Model, ev.Delta.Text, false, nil)
			}
		case "message_delta":
			u.CompletionTokens = ev.Usage.OutputTokens
		}
	}
	streamChunk(w, flusher, p.Model, "", true, &u)
	return true, u, ""
}

// --- Gemini ---

func (s *server) tryGemini(w http.ResponseWriter, r *http.Request, p Provider, req *chatRequest) (bool, usage, string) {
	system, msgs := splitSystem(req)
	var contents []map[string]any
	for _, m := range msgs {
		role := "user"
		if m["role"] == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{"role": role,
			"parts": []map[string]any{{"text": messageText(m)}}})
	}
	payload := map[string]any{"contents": contents}
	if system != "" {
		payload["systemInstruction"] = map[string]any{"parts": []map[string]any{{"text": system}}}
	}
	body, _ := json.Marshal(payload)
	action := "generateContent"
	if req.Stream {
		action = "streamGenerateContent?alt=sse"
	}
	url := strings.TrimRight(p.BaseURL, "/") + "/v1beta/models/" + p.Model + ":" + action
	httpReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, usage{}, err.Error()
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if k := p.key(); k != "" {
		httpReq.Header.Set("x-goog-api-key", k)
	}
	cl, cerr := s.clientFor(p.ProxyURL)
	if cerr != nil {
		return false, usage{}, cerr.Error()
	}
	resp, err := cl.Do(httpReq)
	if err != nil {
		return false, usage{}, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return false, usage{}, fmt.Sprintf("%s: HTTP %d: %s", p.Name, resp.StatusCode, strings.TrimSpace(string(data)))
	}
	parse := func(data []byte) (string, usage) {
		var parsed struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata struct {
				PromptTokenCount     int `json:"promptTokenCount"`
				CandidatesTokenCount int `json:"candidatesTokenCount"`
			} `json:"usageMetadata"`
		}
		json.Unmarshal(data, &parsed)
		var sb strings.Builder
		if len(parsed.Candidates) > 0 {
			for _, part := range parsed.Candidates[0].Content.Parts {
				sb.WriteString(part.Text)
			}
		}
		return sb.String(), usage{parsed.UsageMetadata.PromptTokenCount, parsed.UsageMetadata.CandidatesTokenCount}
	}
	if !req.Stream {
		data, _ := io.ReadAll(resp.Body)
		text, u := parse(data)
		openAIResponse(w, p.Model, text, u)
		return true, u, ""
	}
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	var u usage
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		text, pu := parse([]byte(strings.TrimSpace(line[5:])))
		if pu.PromptTokens > 0 {
			u = pu
		}
		if text != "" {
			streamChunk(w, flusher, p.Model, text, false, nil)
		}
	}
	streamChunk(w, flusher, p.Model, "", true, &u)
	return true, u, ""
}
