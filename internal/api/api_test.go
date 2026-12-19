package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"preflight/internal/checks"
	"preflight/internal/model"
)

type fakeResolver struct {
	txt    map[string][]string
	mx     map[string][]*net.MX
	host   map[string][]string
	addr   map[string][]string
	ds     map[string][]string
	dnskey map[string][]string
}

func (f *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return f.txt[name], nil
}
func (f *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return f.mx[name], nil
}
func (f *fakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	return f.host[name], nil
}
func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return f.addr[addr], nil
}
func (f *fakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	return "", nil
}
func (f *fakeResolver) LookupDS(_ context.Context, name string) ([]string, error) {
	return f.ds[name], nil
}
func (f *fakeResolver) LookupDNSKEY(_ context.Context, name string) ([]string, error) {
	return f.dnskey[name], nil
}

var (
	dkimOnce sync.Once
	dkimTXT  string
)

func testDKIMTXT(t *testing.T) string {
	t.Helper()
	dkimOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			panic(err)
		}
		dkimTXT = "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	})
	return dkimTXT
}

func newFakeResolver(t *testing.T) *fakeResolver {
	t.Helper()
	return &fakeResolver{
		txt: map[string][]string{
			"example.test":                    {"v=spf1 ip4:203.0.113.0/24 -all"},
			"default._domainkey.example.test": {testDKIMTXT(t)},
			"_dmarc.example.test":             {"v=DMARC1; p=reject; rua=mailto:dmarc@example.test"},
			"_smtp._tls.example.test":         {"v=TLSRPTv1; rua=mailto:tls@example.test"},
		},
		mx: map[string][]*net.MX{
			"example.test": {{Host: "mail.example.test.", Pref: 10}},
		},
		host: map[string][]string{
			"mail.example.test": {"203.0.113.25"},
		},
		ds: map[string][]string{
			"example.test": {"example.test. 3600 IN DS 12345 13 2 ABCD"},
		},
		dnskey: map[string][]string{
			"example.test": {"example.test. 3600 IN DNSKEY 257 3 13 AAAA"},
		},
	}
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	c := checks.New(newFakeResolver(t))
	c.CheckTLS = false
	s := New("https://preflight.test", c)
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func getBody(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

func TestLandingPage(t *testing.T) {
	ts := newTestServer(t)
	resp, body := getBody(t, ts.URL+"/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	for _, want := range []string{"Run preflight", "OpenAPI", "llms.txt", "What to enter", "FAQ", "How to read these values", "https://m8ven.ai/badge/mcp/ovidiurg/preflight"} {
		if !strings.Contains(body, want) {
			t.Fatalf("landing page missing %q", want)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "style-src 'sha256-") || strings.Contains(csp, "unsafe-inline") ||
		strings.Contains(csp, "styleHash") || !strings.Contains(csp, "require-trusted-types-for 'script'") ||
		!strings.Contains(csp, "trusted-types 'none'") || !strings.Contains(csp, "img-src 'self' data: https://m8ven.ai") {
		t.Fatalf("CSP = %q", csp)
	}
	if strings.Contains(body, `href="/style.css"`) || !strings.Contains(body, "<style>") || !strings.Contains(body, ":root{") {
		t.Fatal("landing should inline the stylesheet with a CSP hash")
	}
	cssResp, cssBody := getBody(t, ts.URL+"/style.css")
	if cssResp.StatusCode != http.StatusOK || !strings.Contains(cssResp.Header.Get("Content-Type"), "text/css") || !strings.Contains(cssBody, ":root{") {
		t.Fatalf("style.css: %d %q", cssResp.StatusCode, cssResp.Header.Get("Content-Type"))
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "max-age=300") {
		t.Fatalf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get("X-Robots-Tag") != "" {
		t.Fatal("landing page must stay indexable")
	}
	if !strings.Contains(resp.Header.Get("Link"), `rel="describedby"`) {
		t.Fatalf("Link header = %q", resp.Header.Get("Link"))
	}
}

func TestLandingPageWithReport(t *testing.T) {
	ts := newTestServer(t)
	resp, body := getBody(t, ts.URL+"/?domain=example.test&selector=default&ip=203.0.113.25")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	for _, want := range []string{"example.test", "grade A", "SPF record", "DKIM key"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestDomainEndpointAndCache(t *testing.T) {
	ts := newTestServer(t)
	url := ts.URL + "/v1/domain/example.test"

	resp, body := getBody(t, url)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("X-Robots-Tag = %q", resp.Header.Get("X-Robots-Tag"))
	}
	var first model.Report
	if err := json.Unmarshal([]byte(body), &first); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if first.Domain != "example.test" || len(first.Checks) == 0 || first.Cached {
		t.Fatalf("report = %+v", first)
	}
	if first.Score < 90 || first.Grade != "A" {
		t.Fatalf("score = %d (%s)", first.Score, first.Grade)
	}
	for _, c := range first.Checks {
		if c.Status == model.StatusPass && c.Fix != "" {
			t.Fatalf("pass check %s still carries a fix: %q", c.ID, c.Fix)
		}
	}

	_, body = getBody(t, url)
	var second model.Report
	if err := json.Unmarshal([]byte(body), &second); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !second.Cached {
		t.Fatal("second request should hit the cache")
	}
}

func TestDomainEndpointRejectsInvalidDomain(t *testing.T) {
	ts := newTestServer(t)
	resp, body := getBody(t, ts.URL+"/v1/domain/bad_domain")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d: %s", resp.StatusCode, body)
	}
}

func TestRateLimit(t *testing.T) {
	ts := newTestServer(t)
	url := ts.URL + "/v1/domain/example.test"
	for i := 0; i < 30; i++ {
		resp, body := getBody(t, url)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d: %s", i, resp.StatusCode, body)
		}
	}
	resp, body := getBody(t, url)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
}

func TestPreflightEndpoint(t *testing.T) {
	ts := newTestServer(t)
	client := ts.Client()

	post := func(body string) (*http.Response, string) {
		resp, err := client.Post(ts.URL+"/v1/preflight", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	resp, body := post(`{"domain":"example.test","dkim_selectors":["default"],"sending_ips":["203.0.113.25"]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid request: status %d: %s", resp.StatusCode, body)
	}
	var report model.Report
	if err := json.Unmarshal([]byte(body), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if report.Domain != "example.test" || len(report.Checks) == 0 {
		t.Fatalf("report = %+v", report)
	}

	bad := []string{
		`{"domain":"example.test","unknown":true}`,
		`{"domain":"example.test","sending_ips":["1.1.1.1","2.2.2.2","3.3.3.3","4.4.4.4","5.5.5.5","6.6.6.6"]}`,
		`{"domain":"example.test","dkim_selectors":["bad selector"]}`,
		`{"domain":""}`,
		`not json`,
	}
	for _, body := range bad {
		resp, out := post(body)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %q: status %d: %s", body, resp.StatusCode, out)
		}
	}

	getResp, err := client.Get(ts.URL + "/v1/preflight")
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/preflight status = %d", getResp.StatusCode)
	}
}

func TestDocsEndpoints(t *testing.T) {
	ts := newTestServer(t)

	resp, body := getBody(t, ts.URL+"/llms.txt")
	if resp.StatusCode != http.StatusOK ||
		!strings.Contains(body, "# Preflight") ||
		!strings.Contains(body, "Base URL: https://preflight.test/") ||
		!strings.Contains(body, "- [Full API reference](https://preflight.test/llms-full.txt)") {
		t.Fatalf("llms.txt status = %d: %s", resp.StatusCode, body)
	}
	resp, body = getBody(t, ts.URL+"/llms-full.txt")
	if resp.StatusCode != http.StatusOK ||
		!strings.Contains(body, "POST https://preflight.test/v1/verify") ||
		!strings.Contains(body, "Mcp-Session-Id") {
		t.Fatalf("llms-full.txt status = %d: %s", resp.StatusCode, body)
	}

	resp, body = getBody(t, ts.URL+"/openapi.json")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("openapi status = %d", resp.StatusCode)
	}
	var spec map[string]any
	if err := json.Unmarshal([]byte(body), &spec); err != nil {
		t.Fatalf("invalid openapi JSON: %v", err)
	}
	if spec["openapi"] != "3.1.0" {
		t.Fatalf("openapi = %v", spec["openapi"])
	}

	resp, body = getBody(t, ts.URL+"/robots.txt")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Disallow: /v1/") {
		t.Fatalf("robots.txt status = %d: %s", resp.StatusCode, body)
	}
	resp, body = getBody(t, ts.URL+"/sitemap.xml")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "<loc>https://preflight.test/</loc>") {
		t.Fatalf("sitemap status = %d: %s", resp.StatusCode, body)
	}

	t.Setenv("INDEXNOW_KEY", "testkey123")
	resp, body = getBody(t, ts.URL+"/testkey123.txt")
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(body) != "testkey123" {
		t.Fatalf("indexnow key status = %d: %s", resp.StatusCode, body)
	}
	resp, _ = getBody(t, ts.URL+"/wrong.txt")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unexpected key status = %d", resp.StatusCode)
	}
}

func TestMCP(t *testing.T) {
	ts := newTestServer(t)
	client := ts.Client()

	do := func(payload, sid, accept, origin, version string) (*http.Response, string) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if version != "" {
			req.Header.Set("MCP-Protocol-Version", version)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /mcp: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	resp, body := do(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`, "", "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"2025-06-18"`) {
		t.Fatalf("initialize: %d %s", resp.StatusCode, body)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("initialize did not return Mcp-Session-Id")
	}

	resp, _ = do(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "", "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tools/list without session = %d", resp.StatusCode)
	}

	resp, _ = do(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, "wrong", "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("tools/list with unknown session = %d", resp.StatusCode)
	}

	resp, _ = do(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, sid, "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("notification status = %d", resp.StatusCode)
	}

	resp, body = do(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`, sid, "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "preflight_domain") || !strings.Contains(body, `"readOnlyHint":true`) {
		t.Fatalf("tools/list: %d %s", resp.StatusCode, body)
	}

	resp, body = do(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"preflight_domain","arguments":{"domain":"example.test"}}}`, sid, "application/json, text/event-stream", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "SPF record") {
		t.Fatalf("tools/call: %d %s", resp.StatusCode, body)
	}

	resp, body = do(`{"jsonrpc":"2.0","id":6,"method":"ping"}`, sid, "application/json", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"result":{}`) {
		t.Fatalf("ping: %d %s", resp.StatusCode, body)
	}

	resp, body = do(`{"jsonrpc":"2.0","id":7,"method":"nope"}`, sid, "application/json", "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "-32601") {
		t.Fatalf("unknown method: %d %s", resp.StatusCode, body)
	}

	resp, body = do(`{"jsonrpc":"2.0","id":8,"method":"ping"}`, sid, "text/event-stream", "", "")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "event: message\ndata: ") {
		t.Fatalf("sse ping: %d %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("sse content-type = %q", ct)
	}

	resp, _ = do(`{"jsonrpc":"2.0","id":9,"method":"ping"}`, sid, "application/json", "", "1999-01-01")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad protocol version = %d", resp.StatusCode)
	}

	resp, _ = do(`[{"jsonrpc":"2.0","id":10,"method":"ping"}]`, sid, "application/json", "", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("batch status = %d", resp.StatusCode)
	}

	resp, _ = do(`{"jsonrpc":"2.0","id":11,"method":"initialize"}`, "", "application/json, text/event-stream", "https://evil.test", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad origin = %d", resp.StatusCode)
	}

	t.Setenv("MCP_ALLOWED_ORIGINS", "https://preflight.test")
	resp, body = do(`{"jsonrpc":"2.0","id":12,"method":"ping"}`, sid, "application/json", "https://preflight.test", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed origin = %d %s", resp.StatusCode, body)
	}

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	getResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp = %d", getResp.StatusCode)
	}
	if allow := getResp.Header.Get("Allow"); !strings.Contains(allow, "POST") || strings.Contains(allow, "GET") {
		t.Fatalf("GET /mcp Allow = %q", allow)
	}

	delReq, err := http.NewRequest(http.MethodDelete, ts.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	delReq.Header.Set("Mcp-Session-Id", sid)
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /mcp = %d", delResp.StatusCode)
	}

	resp, _ = do(`{"jsonrpc":"2.0","id":13,"method":"ping"}`, sid, "application/json", "", "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("ping after delete = %d", resp.StatusCode)
	}
}

func TestNotFoundAndHeaders(t *testing.T) {
	ts := newTestServer(t)

	resp, _ := getBody(t, ts.URL+"/nope")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}

	resp, _ = getBody(t, ts.URL+"/v1/version")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("version status = %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("X-Robots-Tag = %q", resp.Header.Get("X-Robots-Tag"))
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("API Cache-Control = %q, want no-store", cc)
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status = %d", resp2.StatusCode)
	}
}

func TestBulk(t *testing.T) {
	ts := newTestServer(t)
	resp, err := ts.Client().Post(ts.URL+"/v1/bulk", "application/json",
		strings.NewReader(`{"domains":["example.test","bad_domain"],"dkim_selectors":["default"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, b)
	}
	var out bulkResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Reports) != 1 || out.Reports[0].Domain != "example.test" {
		t.Fatalf("reports = %+v", out.Reports)
	}
	if len(out.Errors) != 1 || out.Errors[0].Domain != "bad_domain" {
		t.Fatalf("errors = %+v", out.Errors)
	}
}

func TestVerifyMessage(t *testing.T) {
	ts := newTestServer(t)
	raw := "From: Alice <alice@example.test>\n" +
		"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.test; s=default;\n" +
		"Received-SPF: pass (example.test: domain of example.test) client-ip=203.0.113.25;\n" +
		"Received: from mail.example.test (mail.example.test [203.0.113.25]) by mx.example.test;\n" +
		"Subject: hi\n\nbody\n"
	payload, _ := json.Marshal(map[string]string{"raw": raw})
	resp, err := ts.Client().Post(ts.URL+"/v1/verify", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, b)
	}
	var out verifyResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.FromDomain != "example.test" || out.SendingIP != "203.0.113.25" {
		t.Fatalf("parsed = %+v", out)
	}
	if len(out.DKIM) != 1 || out.DKIM[0].Selector != "default" {
		t.Fatalf("dkim = %+v", out.DKIM)
	}
	if out.Report.Domain != "example.test" {
		t.Fatalf("report domain = %s", out.Report.Domain)
	}

	big, _ := json.Marshal(map[string]string{"raw": "From: a@example.test\n\n" + strings.Repeat("x", 40000)})
	resp2, err := ts.Client().Post(ts.URL+"/v1/verify", "application/json", strings.NewReader(string(big)))
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized verify status = %d", resp2.StatusCode)
	}
}

func TestAPIKey(t *testing.T) {
	ts := newTestServer(t)
	t.Setenv("PREFLIGHT_API_KEY", "beta-secret")

	get := func(key string) *http.Response {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/v1/domain/example.test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if key != "" {
			req.Header.Set("X-API-Key", key)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := get("wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key = %d", resp.StatusCode)
	}
	if resp := get("beta-secret"); resp.StatusCode != http.StatusOK {
		t.Fatalf("correct key = %d", resp.StatusCode)
	}
	if resp := get(""); resp.StatusCode != http.StatusOK {
		t.Fatalf("no key = %d", resp.StatusCode)
	}
}

func TestLimiterAllowN(t *testing.T) {
	l := newLimiter(5, time.Minute)
	if !l.allowN("x", 3) || !l.allowN("x", 2) {
		t.Fatal("expected 5 requests to fit")
	}
	if l.allowN("x", 1) {
		t.Fatal("expected limit")
	}
	if !l.allowN("y", 5) || l.allowN("y", 1) {
		t.Fatal("per-key bucket broken")
	}
}

func TestLandingEscapesInput(t *testing.T) {
	ts := newTestServer(t)
	resp, body := getBody(t, ts.URL+"/?domain=%3Cscript%3Ealert(1)%3C/script%3E")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Fatal("reflected raw script tag")
	}
	if !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("expected escaped payload in error page")
	}
}

func TestValidSelector(t *testing.T) {
	cases := map[string]bool{
		"mail":                  true,
		"20260707":              true,
		"s1":                    true,
		"a-b_c":                 true,
		"a.b":                   true,
		"":                      false,
		".mail":                 false,
		"mail.":                 false,
		"a..b":                  false,
		"-mail":                 false,
		"mail-":                 false,
		"bad/selector":          false,
		"<script>":              false,
		strings.Repeat("a", 64): false,
	}
	for sel, want := range cases {
		if got := validSelector(sel); got != want {
			t.Errorf("validSelector(%q) = %v, want %v", sel, got, want)
		}
	}
}

func TestVerifySanitizesDKIM(t *testing.T) {
	ts := newTestServer(t)
	raw := "From: Alice <alice@example.test>\n" +
		"Return-Path: <bounce@<script>alert(1)</script>>\n" +
		"DKIM-Signature: v=1; d=example.test; s=<script>alert(1)</script>;\n" +
		"DKIM-Signature: v=1; d=example.test; s=default;\n\nbody\n"
	payload, _ := json.Marshal(map[string]string{"raw": raw})
	resp, err := ts.Client().Post(ts.URL+"/v1/verify", "application/json", strings.NewReader(string(payload)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d: %s", resp.StatusCode, b)
	}
	var out verifyResponse
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.DKIM) != 1 || out.DKIM[0].Selector != "default" {
		t.Fatalf("dkim = %+v", out.DKIM)
	}
	if out.ReturnPathDomain != "" {
		t.Fatalf("return path = %q", out.ReturnPathDomain)
	}
	if strings.Contains(string(b), "<script>") {
		t.Fatal("script tag leaked in JSON")
	}
}
