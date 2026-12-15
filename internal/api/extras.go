package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"strings"

	"preflight/internal/checks"
	"preflight/internal/model"
)

// allowRequest applies the free per-IP limit, or the higher beta-key limit
// when a valid X-API-Key is supplied. n is the number of checks to charge.
func (s *Server) allowRequest(r *http.Request, n int) (bool, int, string) {
	key := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if key != "" {
		expected := strings.TrimSpace(os.Getenv("PREFLIGHT_API_KEY"))
		if expected == "" || subtle.ConstantTimeCompare([]byte(key), []byte(expected)) != 1 {
			return false, http.StatusUnauthorized, "invalid API key"
		}
		if !s.keyLimiter.allowN("beta", n) {
			return false, http.StatusTooManyRequests, "rate limit exceeded"
		}
		return true, 0, ""
	}
	if !s.limiter.allowN(clientIP(r), n) {
		return false, http.StatusTooManyRequests, "rate limit exceeded"
	}
	return true, 0, ""
}

func decodeErrorStatus(err error) int {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func writeLimitError(w http.ResponseWriter, status int, msg string) {
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "60")
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

type bulkRequest struct {
	Domains    []string `json:"domains"`
	Selectors  []string `json:"dkim_selectors,omitempty"`
	SendingIPs []string `json:"sending_ips,omitempty"`
}

type bulkError struct {
	Domain string `json:"domain"`
	Error  string `json:"error"`
}

type bulkResponse struct {
	Reports []model.Report `json:"reports"`
	Errors  []bulkError    `json:"errors,omitempty"`
}

func (s *Server) bulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req bulkRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, decodeErrorStatus(err), map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if len(req.Domains) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domains is required"})
		return
	}
	if len(req.Domains) > 10 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many domains (max 10)"})
		return
	}
	if ok, status, msg := s.allowRequest(r, len(req.Domains)); !ok {
		writeLimitError(w, status, msg)
		return
	}

	out := bulkResponse{Reports: make([]model.Report, 0, len(req.Domains))}
	for _, domain := range req.Domains {
		report, err := s.run(r.Context(), model.PreflightRequest{
			Domain:     domain,
			Selectors:  req.Selectors,
			SendingIPs: req.SendingIPs,
		})
		if err != nil {
			out.Errors = append(out.Errors, bulkError{Domain: domain, Error: err.Error()})
			continue
		}
		out.Reports = append(out.Reports, report)
	}
	writeJSON(w, http.StatusOK, out)
}

type verifyRequest struct {
	Raw string `json:"raw"`
}

type verifyDKIM struct {
	Domain   string `json:"domain"`
	Selector string `json:"selector"`
}

type verifyResponse struct {
	FromDomain       string       `json:"from_domain,omitempty"`
	ReturnPathDomain string       `json:"return_path_domain,omitempty"`
	SendingIP        string       `json:"sending_ip,omitempty"`
	DKIM             []verifyDKIM `json:"dkim,omitempty"`
	Report           model.Report `json:"report"`
	Notes            []string     `json:"notes,omitempty"`
}

var (
	reClientIP  = regexp.MustCompile(`(?i)client-ip=([0-9a-f:.]+)`)
	reBracketIP = regexp.MustCompile(`\[([0-9a-fA-F:.]+)\]`)
)

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req verifyRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, decodeErrorStatus(err), map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Raw) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "raw is required"})
		return
	}
	if ok, status, msg := s.allowRequest(r, 1); !ok {
		writeLimitError(w, status, msg)
		return
	}

	parsed, err := parseMessageHeaders(req.Raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	report, err := s.run(r.Context(), model.PreflightRequest{
		Domain:     parsed.fromDomain,
		Selectors:  parsed.selectors,
		SendingIPs: parsed.ips,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	out := verifyResponse{
		FromDomain:       parsed.fromDomain,
		ReturnPathDomain: parsed.returnPathDomain,
		SendingIP:        parsed.sendingIP,
		DKIM:             parsed.dkim,
		Report:           report,
		Notes: []string{
			"DKIM signatures are not cryptographically verified; the report checks the DNS keys and policy.",
			"SPF in the report is evaluated for the From domain; SPF for delivery uses the Return-Path domain.",
		},
	}
	writeJSON(w, http.StatusOK, out)
}

type messageHeaders struct {
	fromDomain       string
	returnPathDomain string
	sendingIP        string
	selectors        []string
	dkim             []verifyDKIM
	ips              []string
}

func parseMessageHeaders(raw string) (messageHeaders, error) {
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return messageHeaders{}, fmt.Errorf("cannot parse message headers: %w", err)
	}
	hdr := msg.Header
	var out messageHeaders

	if v := hdr.Get("From"); v != "" {
		if addr, err := mail.ParseAddress(v); err == nil {
			out.fromDomain = checks.NormalizeDomain(domainOf(addr.Address))
		}
	}
	if out.fromDomain == "" {
		return out, fmt.Errorf("no usable From domain in message")
	}

	if v := hdr.Get("Return-Path"); v != "" {
		out.returnPathDomain = checks.NormalizeDomain(domainOf(strings.Trim(v, "<> \t")))
	}

	for _, v := range hdr["Received-Spf"] {
		if m := reClientIP.FindStringSubmatch(v); m != nil && net.ParseIP(m[1]) != nil {
			out.sendingIP = m[1]
			break
		}
	}
	if out.sendingIP == "" {
		for _, v := range hdr["Received"] {
			if m := reBracketIP.FindStringSubmatch(v); m != nil && net.ParseIP(m[1]) != nil {
				out.sendingIP = m[1]
				break
			}
		}
	}
	if out.sendingIP != "" {
		out.ips = []string{out.sendingIP}
	}

	seen := map[string]bool{}
	for _, v := range hdr["Dkim-Signature"] {
		if len(out.dkim) >= 20 {
			break
		}
		tags := parseHeaderTags(v)
		d := checks.NormalizeDomain(strings.TrimSpace(tags["d"]))
		sel := strings.TrimSpace(tags["s"])
		if d == "" || !validSelector(sel) {
			continue
		}
		key := d + "|" + sel
		if seen[key] {
			continue
		}
		seen[key] = true
		out.dkim = append(out.dkim, verifyDKIM{Domain: d, Selector: sel})
		if len(out.selectors) < 10 {
			out.selectors = append(out.selectors, sel)
		}
	}
	return out, nil
}

func parseHeaderTags(v string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.IndexByte(part, '='); i > 0 {
			out[strings.ToLower(strings.TrimSpace(part[:i]))] = strings.TrimSpace(part[i+1:])
		}
	}
	return out
}

func domainOf(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	i := strings.LastIndexByte(address, '@')
	if i < 0 || i == len(address)-1 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(address[i+1:], "."))
}
