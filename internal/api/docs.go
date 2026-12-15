package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

func (s *Server) llms(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprintf(w, `# Preflight

> Free email deliverability preflight for a domain: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC presence, BIMI, MX/PTR/STARTTLS and DNSBL, with a score, grade and fixes. No accounts, no tracking.

Base URL: %[1]s/

## Start here

- [Landing, field guide and FAQ](%[1]s/): manual form and how to read domain, DKIM selector and sending IP from an email header
- [Full API reference](%[1]s/llms-full.txt): endpoints, JSON fields, MCP transport, limits and examples
- [OpenAPI 3.1 schema](%[1]s/openapi.json): machine-readable schema
- [Agent skill](https://github.com/ovidiurg/preflight/blob/master/skill/SKILL.md): when and how to use the API

## Endpoints

- [Domain report](%[1]s/v1/domain/{domain}): GET; optional query selectors=mail,google, ips=203.0.113.10, tls=false
- [Preflight check](%[1]s/v1/preflight): POST JSON with domain, dkim_selectors, sending_ips
- [Bulk check](%[1]s/v1/bulk): POST up to 10 domains
- [Header analysis](%[1]s/v1/verify): POST raw message headers; extracts From, Return-Path, DKIM selector and sending IP
- [MCP endpoint](%[1]s/mcp): Streamable HTTP 2025-06-18, tool preflight_domain
- [Version](%[1]s/v1/version) and [health](%[1]s/healthz)

## Notes

- Free tier: 30 requests/minute/IP; an optional X-API-Key raises it to 300/minute.
- Results are cached for one hour; max 10 selectors and 5 sending IPs per request.
- Bulk max 10 domains; verify and MCP bodies max 32 KiB.
- This API never sends email and stores no message content or raw headers.
`, s.baseURL)
}

func (s *Server) llmsFull(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprintf(w, `# Preflight — full API reference

> Free email deliverability preflight for a domain: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC presence, BIMI, MX/PTR/STARTTLS and DNSBL, with a score, grade and fixes. No accounts, no tracking, no data at rest.

Base URL: %[1]s/

## Domain report

GET %[1]s/v1/domain/{domain}

Optional query parameters:

- selectors=mail,google — DKIM selectors (max 10)
- ips=203.0.113.10 — sending IPs (max 5, comma-separated)
- tls=false — skip MX STARTTLS probes

Example:

    curl "%[1]s/v1/domain/example.com"

## Preflight check

POST %[1]s/v1/preflight with Content-Type: application/json:

    {"domain":"example.com","dkim_selectors":["mail"],"sending_ips":["203.0.113.10"]}

Fields: domain (required), dkim_selectors (array, max 10), sending_ips (array, max 5), check_tls (boolean, optional).

## Bulk check

POST %[1]s/v1/bulk:

    {"domains":["a.example","b.example"],"dkim_selectors":["mail"],"sending_ips":["203.0.113.10"]}

Up to 10 domains. Response: {"reports":[...],"errors":[{"domain":"...","error":"..."}]}.

## Header analysis

POST %[1]s/v1/verify with a JSON body {"raw":"<message headers and body>"} (max 32 KiB; only headers are parsed).

It extracts the From domain, Return-Path domain, DKIM d=/s= pairs and the sending IP (Received-SPF client-ip= or the topmost Received: from line), then runs the checks for the From domain.

Example header:

    DKIM-Signature: v=1; ... d=accounts.google.com; s=20260707; ...
    Received: from mail-sor-f69.google.com (209.85.220.69) ...
    Received-SPF: pass ... client-ip=209.85.220.69

DKIM signatures are not cryptographically verified; the report checks DNS keys and policy. SPF in the report is evaluated for the From domain; delivery SPF uses the Return-Path domain.

## Response model

    {"domain":"example.com","score":100,"grade":"A","checks":[...],
     "recommendations":[...],"checked_at":"...","cached":false}

- score: 0-100; grade: A-F
- checks[]: id, group, title, status (pass, warn, fail, info), message, optional fix, details
- recommendations: fixes ordered by weight
- weights: DMARC 30, SPF 25, DKIM 25, infra 7, MTA-STS 5, TLS-RPT 3, DNSSEC 3, BIMI 2; DNSBL does not change the score
- cache hits are cheap; results are cached for one hour

## MCP transport

POST %[1]s/mcp implements MCP Streamable HTTP (protocol 2025-06-18) with one tool, preflight_domain:

    {"domain":"example.com","selectors":["mail"],"sending_ips":["203.0.113.10"]}

Flow:

1. initialize returns an Mcp-Session-Id response header.
2. Send Mcp-Session-Id and MCP-Protocol-Version: 2025-06-18 on later requests.
3. Notifications return 202; GET /mcp returns 405; DELETE /mcp ends the session (204).
4. Responses are JSON, or SSE when the client accepts only text/event-stream.
5. Batches are rejected; body max 32 KiB; Origin allowlist applies.

## Limits and headers

- 30 requests/minute/IP; optional X-API-Key raises it to 300/minute; 429 carries Retry-After
- invalid API key: 401; invalid input: 400; body too large: 413
- API and MCP responses are Cache-Control: no-store and X-Robots-Tag: noindex
- this API never sends email and stores no message content or raw headers

## Other

- [Landing, field guide and FAQ](%[1]s/)
- [OpenAPI 3.1 schema](%[1]s/openapi.json)
- [Short llms.txt](%[1]s/llms.txt)
`, s.baseURL)
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /v1/\nDisallow: /mcp\nDisallow: /healthz\n\nSitemap: %s/sitemap.xml\n", s.baseURL)
}

func (s *Server) indexNow(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(os.Getenv("INDEXNOW_KEY"))
	if key == "" || r.PathValue("name") != key+".txt" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprint(w, key)
}

func (s *Server) sitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprintf(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"+
		"<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n"+
		"  <url><loc>%s/</loc></url>\n"+
		"</urlset>\n", s.baseURL)
}

func (s *Server) openapi(w http.ResponseWriter, r *http.Request) {
	spec := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "Preflight",
			"version":     Version,
			"description": "Email deliverability preflight checks",
		},
		"servers":  []any{map[string]any{"url": s.baseURL}},
		"security": []any{map[string]any{}, map[string]any{"betaKey": []string{}}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"betaKey": map[string]any{"type": "apiKey", "in": "header", "name": "X-API-Key"},
			},
		},
		"paths": map[string]any{
			"/v1/domain/{domain}": map[string]any{
				"get": map[string]any{
					"operationId": "preflightDomain",
					"summary":     "Run all checks for a domain",
					"parameters": []any{
						map[string]any{"name": "domain", "in": "path", "required": true, "schema": map[string]string{"type": "string"}},
						map[string]any{"name": "selectors", "in": "query", "schema": map[string]string{"type": "string"}},
						map[string]any{"name": "ips", "in": "query", "schema": map[string]string{"type": "string"}},
					},
					"responses": map[string]any{"200": map[string]any{"description": "report"}},
				},
			},
			"/v1/bulk": map[string]any{
				"post": map[string]any{
					"operationId": "preflightBulk",
					"summary":     "Run checks for up to 10 domains",
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"domains":        map[string]any{"type": "array", "maxItems": 10, "items": map[string]string{"type": "string"}},
								"dkim_selectors": map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
								"sending_ips":    map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
							},
							"required": []string{"domains"},
						}}},
					},
					"responses": map[string]any{"200": map[string]any{"description": "reports and per-domain errors"}},
				},
			},
			"/v1/verify": map[string]any{
				"post": map[string]any{
					"operationId": "preflightVerify",
					"summary":     "Analyse raw message headers and run the checks",
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
							"type":       "object",
							"properties": map[string]any{"raw": map[string]string{"type": "string", "description": "RFC 822 message headers and body, at most 32 KiB; only headers are parsed"}},
							"required":   []string{"raw"},
						}}},
					},
					"responses": map[string]any{"200": map[string]any{"description": "parsed inputs and report"}},
				},
			},
			"/v1/preflight": map[string]any{
				"post": map[string]any{
					"operationId": "preflightCheck",
					"summary":     "Run checks with selectors and sending IPs",
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"domain":         map[string]string{"type": "string"},
								"dkim_selectors": map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
								"sending_ips":    map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
								"check_tls":      map[string]string{"type": "boolean"},
							},
							"required": []string{"domain"},
						}}},
					},
					"responses": map[string]any{"200": map[string]any{"description": "report"}},
				},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(spec)
}
