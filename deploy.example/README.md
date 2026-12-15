# Deployment example

Generic example for running Preflight behind Apache with systemd.
Replace `preflight.example.com`, paths and certificate names with your own.
Do not commit real secrets: put them in `/etc/preflight/env` (0600).

Files:

- `preflight.service` — hardened systemd unit, loopback `127.0.0.1:8090`;
- `env.example` — optional runtime settings (`PREFLIGHT_DNS`, `PREFLIGHT_API_KEY`,
  `INDEXNOW_KEY`, `MCP_ALLOWED_ORIGINS`);
- `apache-preflight.conf` — HTTP→HTTPS redirect and TLS reverse proxy;
- `preflight-healthcheck`, `preflight-health.service`, `preflight-health.timer` —
  optional 5-minute health check with mail alerts on state changes.

Sketch:

```sh
# build and install the binary
make build
sudo useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin preflight
sudo install -d -o root -g root -m 0755 /opt/preflight
sudo install -o root -g root -m 0755 bin/preflight /opt/preflight/preflight

# runtime settings (never in git)
sudo install -d -o root -g root -m 0755 /etc/preflight
sudo install -o root -g root -m 0600 env.example /etc/preflight/env
sudo editor /etc/preflight/env

# systemd
sudo install -o root -g root -m 0644 preflight.service /etc/systemd/system/preflight.service
sudo systemctl daemon-reload
sudo systemctl enable --now preflight

# Apache: replace the example domain first
sudo install -o root -g root -m 0644 apache-preflight.conf \
  /etc/apache2/sites-available/preflight.conf
sudo apache2ctl configtest && sudo systemctl reload apache2
```

The service only listens on loopback; Apache terminates TLS on 443 and
overwrites `X-Forwarded-For` with the client address. The Apache body limit
(`LimitRequestBody 32768`) matches the application's 32 KiB cap for
`/v1/verify` and `/mcp`.
