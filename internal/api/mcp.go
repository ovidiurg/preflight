package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"preflight/internal/model"
)

const (
	mcpProtocolVersion = "2025-06-18"
	mcpMaxBody         = 32 * 1024
	mcpSessionTTL      = time.Hour
	mcpMaxSessions     = 512
)

var mcpProtocols = map[string]bool{
	"2025-06-18": true,
	"2025-03-26": true,
	"2024-11-05": true,
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// mcp implements the MCP Streamable HTTP transport: POST for messages,
// DELETE for session termination, GET returns 405 (no server-initiated
// stream). Sessions are issued on initialize and validated on every later
// request.
func (s *Server) mcp(w http.ResponseWriter, r *http.Request) {
	if !s.mcpOriginAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !mcpProtocols[v] {
		writeRPCError(w, r, nil, -32600, "unsupported MCP-Protocol-Version", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "server-initiated SSE stream not offered", http.StatusMethodNotAllowed)
		return
	case http.MethodDelete:
		sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
		if sid == "" {
			http.Error(w, "missing Mcp-Session-Id", http.StatusBadRequest)
			return
		}
		if !s.dropSession(sid) {
			http.Error(w, "unknown session", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if ok, status, msg := s.allowRequest(r, 1); !ok {
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		writeRPCError(w, r, nil, -32000, msg, status)
		return
	}
	if a := r.Header.Get("Accept"); a != "" &&
		!strings.Contains(a, "application/json") &&
		!strings.Contains(a, "text/event-stream") &&
		!strings.Contains(a, "*/*") {
		http.Error(w, "Accept must include application/json or text/event-stream", http.StatusNotAcceptable)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBody))
	if err != nil {
		status := http.StatusBadRequest
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			status = http.StatusRequestEntityTooLarge
		}
		writeRPCError(w, r, nil, -32700, "request body too large or unreadable", status)
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		writeRPCError(w, r, nil, -32700, "empty body", http.StatusBadRequest)
		return
	}
	if body[0] == '[' {
		writeRPCError(w, r, nil, -32600, "JSON-RPC batches are not supported", http.StatusBadRequest)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPCError(w, r, nil, -32700, "parse error", http.StatusBadRequest)
		return
	}
	if req.JSONRPC != "2.0" {
		writeRPCError(w, r, req.ID, -32600, "jsonrpc must be 2.0", http.StatusBadRequest)
		return
	}

	if req.Method == "" || len(req.ID) == 0 {
		// JSON-RPC response from the client, or a notification: accept it.
		w.WriteHeader(http.StatusAccepted)
		return
	}

	sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if req.Method != "initialize" {
		if sid == "" {
			writeRPCError(w, r, req.ID, -32600, "missing Mcp-Session-Id", http.StatusBadRequest)
			return
		}
		if !s.sessionValid(sid) {
			writeRPCError(w, r, req.ID, -32600, "unknown or expired session", http.StatusNotFound)
			return
		}
	}

	switch req.Method {
	case "initialize":
		newSID, err := s.newSession()
		if err != nil {
			writeRPCError(w, r, req.ID, -32603, "cannot create session", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Mcp-Session-Id", newSID)
		writeRPCResult(w, r, req.ID, map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "preflight", "version": Version},
			"instructions": "Check SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI, MX/PTR/TLS and DNSBL for a domain. " +
				"Inputs are the From domain, the DKIM s= selector and the sending IP from Received-SPF.",
		}, http.StatusOK)
	case "ping":
		writeRPCResult(w, r, req.ID, map[string]any{}, http.StatusOK)
	case "tools/list":
		writeRPCResult(w, r, req.ID, map[string]any{"tools": []any{preflightTool()}}, http.StatusOK)
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name != "preflight_domain" {
			writeRPCError(w, r, req.ID, -32602, "unknown tool", http.StatusOK)
			return
		}
		rr := model.PreflightRequest{
			Domain:     stringArg(p.Arguments["domain"]),
			Selectors:  stringList(p.Arguments["selectors"]),
			SendingIPs: stringList(p.Arguments["sending_ips"]),
		}
		report, err := s.run(r.Context(), rr)
		if err != nil {
			writeRPCResult(w, r, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": err.Error()}},
				"isError": true,
			}, http.StatusOK)
			return
		}
		b, err := json.Marshal(report)
		if err != nil {
			writeRPCError(w, r, req.ID, -32603, "cannot encode report", http.StatusOK)
			return
		}
		writeRPCResult(w, r, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": string(b)}},
		}, http.StatusOK)
	default:
		writeRPCError(w, r, req.ID, -32601, "method not found: "+req.Method, http.StatusOK)
	}
}

func preflightTool() map[string]any {
	return map[string]any{
		"name":        "preflight_domain",
		"description": "Check SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI, MX/PTR/TLS and DNSBL for a domain.",
		"annotations": map[string]any{
			"title":           "Email deliverability preflight",
			"readOnlyHint":    true,
			"destructiveHint": false,
			"idempotentHint":  true,
			"openWorldHint":   true,
		},
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain":      map[string]string{"type": "string", "description": "From/signing domain to audit"},
				"selectors":   map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "DKIM selectors from the s= tag"},
				"sending_ips": map[string]any{"type": "array", "items": map[string]string{"type": "string"}, "description": "Sending IPs from Received-SPF client-ip="},
			},
			"required": []string{"domain"},
		},
	}
}

func (s *Server) mcpOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	allowed := strings.TrimSpace(os.Getenv("MCP_ALLOWED_ORIGINS"))
	if allowed == "" {
		allowed = "https://preflight.pinkaddress.org"
	}
	for _, o := range strings.Split(allowed, ",") {
		if strings.EqualFold(strings.TrimSpace(o), origin) {
			return true
		}
	}
	return false
}

func (s *Server) newSession() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b[:])
	now := time.Now()
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	for k, exp := range s.mcpSessions {
		if now.After(exp) {
			delete(s.mcpSessions, k)
		}
	}
	if len(s.mcpSessions) >= mcpMaxSessions {
		for k := range s.mcpSessions {
			delete(s.mcpSessions, k)
			break
		}
	}
	s.mcpSessions[id] = now.Add(mcpSessionTTL)
	return id, nil
}

func (s *Server) sessionValid(id string) bool {
	now := time.Now()
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	exp, ok := s.mcpSessions[id]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.mcpSessions, id)
		return false
	}
	s.mcpSessions[id] = now.Add(mcpSessionTTL)
	return true
}

func (s *Server) dropSession(id string) bool {
	s.mcpMu.Lock()
	defer s.mcpMu.Unlock()
	if _, ok := s.mcpSessions[id]; !ok {
		return false
	}
	delete(s.mcpSessions, id)
	return true
}

func stringArg(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}

func stringList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range arr {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func writeRPCResult(w http.ResponseWriter, r *http.Request, id json.RawMessage, result any, status int) {
	writeRPCPayload(w, r, status, map[string]any{"jsonrpc": "2.0", "id": rpcID(id), "result": result})
}

func writeRPCError(w http.ResponseWriter, r *http.Request, id json.RawMessage, code int, msg string, status int) {
	writeRPCPayload(w, r, status, map[string]any{"jsonrpc": "2.0", "id": rpcID(id), "error": rpcError{Code: code, Message: msg}})
}

func rpcID(id json.RawMessage) any {
	if len(id) == 0 {
		return nil
	}
	return id
}

func writeRPCPayload(w http.ResponseWriter, r *http.Request, status int, payload any) {
	if status == http.StatusOK && wantsSSE(r) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(status)
		b, _ := json.Marshal(payload)
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func wantsSSE(r *http.Request) bool {
	a := r.Header.Get("Accept")
	return strings.Contains(a, "text/event-stream") &&
		!strings.Contains(a, "application/json") &&
		!strings.Contains(a, "*/*")
}
