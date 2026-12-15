---
name: preflight
description: Check email deliverability for a domain (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI, MX/PTR/TLS, DNSBL), read the score/fixes and extract the right inputs from an email header. Use before sending mail, after DNS changes, or when mail is filtered.
---

# Preflight

Free email deliverability checks over HTTP and MCP.

Base URL: `https://preflight.pinkaddress.org`

## When to use

- before a campaign or transactional email launch;
- after changing SPF, DKIM, DMARC, MX or MTA-STS records;
- when mail lands in spam and you need the DNS-side reason;
- when onboarding a new sending domain.

## Quick check

```sh
curl -s "https://preflight.pinkaddress.org/v1/domain/example.com"
```

Optional query parameters:

```text
selectors=mail,google     DKIM selectors (max 10)
ips=203.0.113.10          sending IPs (max 5, comma-separated)
tls=false                 skip MX STARTTLS probes
```

## Full check

```sh
curl -s -X POST https://preflight.pinkaddress.org/v1/preflight \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","dkim_selectors":["mail"],"sending_ips":["203.0.113.10"]}'
```

JSON field names: `domain`, `dkim_selectors`, `sending_ips`, `check_tls`.

Bulk (max 10 domains):

```sh
curl -s -X POST https://preflight.pinkaddress.org/v1/bulk \
  -H 'Content-Type: application/json' \
  -d '{"domains":["a.example","b.example"],"dkim_selectors":["mail"]}'
```

Raw header analysis (max 32 KiB; only headers are parsed):

```sh
curl -s -X POST https://preflight.pinkaddress.org/v1/verify \
  -H 'Content-Type: application/json' \
  -d '{"raw":"From: ...\nDKIM-Signature: ... d=example.com; s=mail; ...\n..."}'
```

`/v1/verify` extracts the From domain, Return-Path domain, DKIM `d=`/`s=`
pairs and the sending IP, then runs the checks. DKIM signatures are not
cryptographically verified.

## Reading the result

- `score` 0–100 and `grade` A–F;
- `checks[]` with `id`, `status` (`pass`, `warn`, `fail`, `info`),
  `message`, optional `fix` and `details`;
- `recommendations` lists the fixes ordered by weight;
- `cached: true` means the answer comes from the one-hour cache.

Weights: DMARC 30, SPF 25, DKIM 25, infra 7, MTA-STS 5, TLS-RPT 3,
DNSSEC 3, BIMI 2. Blocklists do not change the score.

## Inputs from an email header

- **domain**: the From/signing domain (`d=` in `DKIM-Signature`);
- **DKIM selector**: the `s=` tag, looked up at `<s>._domainkey.<d>`;
- **sending IP**: `client-ip=` in `Received-SPF`, or the IP in the topmost
  `Received: from` line.

Example:

```text
DKIM-Signature: ... d=accounts.google.com; s=20260707; ...
Received: from mail-sor-f69.google.com (209.85.220.69) ...
Received-SPF: pass ... client-ip=209.85.220.69

domain=accounts.google.com  selector=20260707  sending_ip=209.85.220.69
```

Leave the selector empty to try common selectors. An explicit selector is
checked exactly and fails the DKIM group when it does not exist.

## Limits and behaviour

- 30 requests/minute/IP; with an operator-issued `X-API-Key` the limit is
  300/minute; `429` carries `Retry-After`;
- results cached for one hour;
- read-only, no accounts, no data at rest;
- `/v1/` and `/mcp` are `noindex`.

## MCP

Streamable HTTP, protocol `2025-06-18`:

```text
POST /mcp   initialize            -> Mcp-Session-Id header
POST /mcp   notifications/initialized -> 202
POST /mcp   tools/list, tools/call, ping  (send Mcp-Session-Id and
            MCP-Protocol-Version: 2025-06-18)
GET  /mcp                         -> 405 (no server-initiated stream)
DELETE /mcp  with Mcp-Session-Id  -> 204
```

Tool: `preflight_domain {domain, selectors, sending_ips}`.
Batches are rejected; send one JSON-RPC message per POST.

## Files

- `https://preflight.pinkaddress.org/llms.txt` — llmstxt.org index with links;
- `https://preflight.pinkaddress.org/llms-full.txt` — full API reference;
- `https://preflight.pinkaddress.org/openapi.json` — schema;
- `https://preflight.pinkaddress.org/` — HTML form with a field guide and FAQ.
