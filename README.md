# Preflight

[![M8ven Score](https://m8ven.ai/badge/mcp/ovidiurg/preflight)](https://m8ven.ai/mcp/ovidiurg/preflight?s=readme)

Email deliverability preflight: one check for SPF, DKIM, DMARC, MTA-STS,
TLS-RPT, DNSSEC presence, BIMI, MX/PTR/TLS and DNSBL, delivered as a JSON
HTTP API, an HTML page and an MCP endpoint.

- No accounts, no signup, no data at rest.
- Results cached for one hour; 30 requests/minute/IP.
- Max 10 DKIM selectors and 5 sending IPs per request.
- API/MCP responses are `Cache-Control: no-store`; verify and MCP bodies are capped at 32 KiB.
- Outbound MTA-STS/SMTP checks only dial public IPs and do not follow redirects.

## Build and run

```sh
make build
ADDR=127.0.0.1:8090 BASE_URL=http://127.0.0.1:8090 ./bin/preflight
```

Environment:

| Variable | Default | Meaning |
|---|---|---|
| `ADDR` | `127.0.0.1:8090` | listen address |
| `BASE_URL` | `http://127.0.0.1:8090` | public base URL used in docs and templates |
| `CHECK_TLS` | `true` | probe MX hosts with STARTTLS |
| `PREFLIGHT_DNS` | — | comma-separated recursive resolvers; defaults to the system resolver configuration |
| `INDEXNOW_KEY` | — | serve `/<key>.txt` for IndexNow verification |
| `MCP_ALLOWED_ORIGINS` | `https://preflight.pinkaddress.org` | comma-separated Origin allowlist for `/mcp` |
| `PREFLIGHT_API_KEY` | — | optional beta key for `X-API-Key`; raises the limit to 300 req/min |

The service queries recursive resolvers directly and does not use local
hostname mappings: a host entry must not shadow the public DNS data being
checked.

## Endpoints

```text
GET  /                      HTML form and result page
GET  /v1/domain/{domain}    run all checks (query: selectors, ips, tls)
POST /v1/preflight          run checks with a JSON body
POST /v1/bulk               run up to 10 domains in one request
POST /v1/verify             extract From/DKIM/IP from raw headers and run checks
GET  /healthz               liveness
GET  /v1/version            version
GET  /style.css             landing stylesheet
GET  /llms.txt              llmstxt.org index with links to docs
GET  /llms-full.txt         full API reference in Markdown
GET  /openapi.json          OpenAPI 3.1 schema
POST /mcp                   MCP Streamable HTTP (preflight_domain)
GET /mcp                    405, no server-initiated stream
DELETE /mcp                 end the session
```

The HTML page includes a short **What to enter** guide and FAQ: the domain
is the From/signing domain, the DKIM selector is the `s=` tag in
`DKIM-Signature` (lookup `<s>._domainkey.<d>`), and the sending IP is
`client-ip=` from `Received-SPF` or the topmost `Received: from` line.

## Agent usage

`skill/SKILL.md` is an agent-facing skill for OpenCode/Claude/Codex: when to
use the API, the endpoints, how to extract `domain`, the DKIM `s=` selector
and the sending IP from an email header, the score weights and the limits.
The repository is public at <https://github.com/ovidiurg/preflight>.
Install the skill for OpenCode with:

```sh
git clone https://github.com/ovidiurg/preflight
cp -r preflight/skill ~/.config/opencode/skills/preflight
```

For Claude/Codex, copy `skill/` into their skills directory.

Bulk: `POST /v1/bulk` with `{"domains":[...],"dkim_selectors":[...],"sending_ips":[...]}`
(max 10). Header analysis: `POST /v1/verify` with `{"raw":"..."}`; it extracts the
From domain, the DKIM `d=`/`s=` pairs and the sending IP, then runs the
checks. Signatures are not cryptographically verified.

Set the optional beta key in the service environment, not in the repository:

```sh
PREFLIGHT_API_KEY=change-me
```

`POST /mcp` exposes `preflight_domain` over MCP Streamable HTTP
(`2025-06-18`) with read-only tool annotations. `server.json` is the published MCP Registry manifest for
`io.github.ovidiurg/preflight@0.1.0`. The server is independently inspected and
listed on [M8ven](https://m8ven.ai/mcp/ovidiurg/preflight).

## Tests

```sh
make check        # go vet + go test
make race         # go test -race
```

GitHub Actions runs `gofmt`, `go vet`, `go test -race`, `go build` and
`govulncheck` on push and weekly.

Tests are hermetic: DNS is a fake resolver, the DNSSEC path uses an
in-process DNS server, and the API tests use `httptest` with `CHECK_TLS=false`.

## Deployment example

See [`deploy.example/`](deploy.example/) for a generic systemd + Apache
reverse-proxy + health-check setup with placeholder hostnames
(`preflight.example.com`) and no real configuration or secrets. Adapt the
paths, domain and certificate names to your own host.

## License

MIT — see [LICENSE](LICENSE).
