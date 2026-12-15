package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

func (s *Server) llms(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	fmt.Fprintf(w, `# Preflight — email deliverability API

Check SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI, MX/PTR/TLS and
blocklists for a domain. Free during the beta, no account, no tracking.

## Endpoints

GET %[1]s/v1/domain/{domain}
    Optional query: selectors=mail,google  ips=203.0.113.10  tls=false

POST %[1]s/v1/preflight
    {"domain":"example.com","dkim_selectors":["mail"],"sending_ips":["203.0.113.10"]}

POST %[1]s/v1/bulk
    {"domains":["a.example","b.example"],"dkim_selectors":["mail"],"sending_ips":["203.0.113.10"]}
    Up to 10 domains; per-domain errors are returned in "errors".

POST %[1]s/v1/verify
    {"raw":"From: ...\nDKIM-Signature: ... d=example.com; s=mail; ...\n..."}
    Extracts From domain, Return-Path domain, DKIM selectors and sending IP,
    then runs the checks. Signatures are not cryptographically verified.

GET %[1]s/v1/version
GET %[1]s/healthz
POST %[1]s/mcp    Streamable HTTP: initialize, tools/list, tools/call, ping
    initialize returns Mcp-Session-Id; send it on every later request.
    Notifications return 202; GET returns 405; DELETE ends the session.

## Examples

curl "%[1]s/v1/domain/example.com"
curl -X POST "%[1]s/v1/preflight" -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","sending_ips":["203.0.113.10"]}'

## Choosing inputs

- domain: the From/signing domain whose SPF, DKIM and DMARC you audit.
- dkim_selectors: the s= tag from DKIM-Signature, looked up at
  <s>._domainkey.<d>; leave empty to try common selectors.
- sending_ips: the SMTP client IP from Received-SPF client-ip= or the
  topmost Received: from line; used for SPF, PTR and DNSBL.

## Notes

- Results are cached for one hour; the same request is cheap.
- Free tier: 30 requests/minute/IP; an optional X-API-Key (beta key,
  set by the operator) raises it to 300/minute. 429 includes Retry-After.
- Bulk accepts at most 10 domains; verify accepts at most 32 KiB.
- The report has a 0-100 score, a grade A-F and a recommendations list.
- This API never sends email and stores no message content or raw headers.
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
