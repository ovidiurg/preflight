package checks

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"

	"preflight/internal/model"
)

func mustFind(t *testing.T, checks []model.Check, id string) model.Check {
	t.Helper()
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	var ids []string
	for _, c := range checks {
		ids = append(ids, c.ID)
	}
	t.Fatalf("check %q not found in %v", id, ids)
	return model.Check{}
}

func TestSPFAuthorizedIP(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"example.com":      {"v=spf1 include:_spf.example.com -all"},
		"_spf.example.com": {"v=spf1 ip4:192.0.2.0/24 -all"},
	}}
	c := &Checker{Resolver: f}
	out := c.runSPF(context.Background(), "example.com", []string{"192.0.2.7"})
	ch := mustFind(t, out, "spf.ip")
	if ch.Status != model.StatusPass {
		t.Fatalf("spf.ip status = %s (%s)", ch.Status, ch.Message)
	}
}

func TestSPFUnauthorizedIP(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"example.com": {"v=spf1 ip4:192.0.2.0/24 -all"},
	}}
	c := &Checker{Resolver: f}
	out := c.runSPF(context.Background(), "example.com", []string{"198.51.100.9"})
	ch := mustFind(t, out, "spf.ip")
	if ch.Status != model.StatusFail {
		t.Fatalf("spf.ip status = %s", ch.Status)
	}
	if !strings.Contains(ch.Message, "198.51.100.9") {
		t.Fatalf("message = %q", ch.Message)
	}
}

func TestSPFLookupBudget(t *testing.T) {
	txt := map[string][]string{}
	var rec strings.Builder
	rec.WriteString("v=spf1")
	for i := 0; i < 11; i++ {
		name := fmt.Sprintf("inc%d.example.com", i)
		rec.WriteString(" include:" + name)
		txt[name] = []string{"v=spf1 -all"}
	}
	rec.WriteString(" -all")
	txt["example.com"] = []string{rec.String()}

	c := &Checker{Resolver: &fakeResolver{txt: txt}}
	out := c.runSPF(context.Background(), "example.com", nil)
	ch := mustFind(t, out, "spf.lookups")
	if ch.Status != model.StatusFail {
		t.Fatalf("spf.lookups status = %s (%s)", ch.Status, ch.Message)
	}
	if !strings.Contains(ch.Message, "limit is 10") {
		t.Fatalf("message = %q", ch.Message)
	}
}

func TestDMARCInheritedFromOrganizationalDomain(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
	}}
	c := &Checker{Resolver: f}
	out := c.runDMARC(context.Background(), "sub.example.com")
	ch := mustFind(t, out, "dmarc.record")
	if ch.Status != model.StatusWarn {
		t.Fatalf("dmarc.record status = %s (%s)", ch.Status, ch.Message)
	}
	if !strings.Contains(ch.Message, "organizational policy") {
		t.Fatalf("message = %q", ch.Message)
	}
	policy := mustFind(t, out, "dmarc.policy")
	if policy.Status != model.StatusPass {
		t.Fatalf("dmarc.policy status = %s (%s)", policy.Status, policy.Message)
	}
}

func TestMXUnresolvedHost(t *testing.T) {
	f := &fakeResolver{
		mx: map[string][]*net.MX{"example.com": {{Host: "missing.example.com.", Pref: 10}}},
	}
	c := &Checker{Resolver: f}
	out := c.runInfra(context.Background(), "example.com", nil)
	ch := mustFind(t, out, "dns.mx")
	if ch.Status != model.StatusFail {
		t.Fatalf("dns.mx status = %s (%s)", ch.Status, ch.Message)
	}
	if !strings.Contains(ch.Message, "missing.example.com") {
		t.Fatalf("message = %q", ch.Message)
	}
}

func TestDNSBLListing(t *testing.T) {
	f := &fakeResolver{host: map[string][]string{
		"example.com.dbl.spamhaus.org": {"127.0.0.2"},
	}}
	c := &Checker{Resolver: f}
	out := c.runDNSBL(context.Background(), "example.com", []string{"203.0.113.9"})
	ch := mustFind(t, out, "dnsbl.listing")
	if ch.Status != model.StatusFail {
		t.Fatalf("dnsbl status = %s", ch.Status)
	}
	if len(ch.Details) == 0 || !strings.Contains(ch.Details[0], "spamhaus") {
		t.Fatalf("details = %v", ch.Details)
	}
}

func TestDKIMDiscoveryVsExplicit(t *testing.T) {
	c := &Checker{Resolver: &fakeResolver{txt: map[string][]string{}}}

	explicit := c.runDKIM(context.Background(), "example.com", []string{"mail"})
	if ch := mustFind(t, explicit, "dkim.record"); ch.Status != model.StatusFail {
		t.Fatalf("explicit dkim.record status = %s", ch.Status)
	}

	discovered := c.runDKIM(context.Background(), "example.com", nil)
	if ch := mustFind(t, discovered, "dkim.record"); ch.Status != model.StatusWarn {
		t.Fatalf("discovery dkim.record status = %s", ch.Status)
	}
}

func TestParseSTSPolicy(t *testing.T) {
	mode, mxes, maxAge := parseSTSPolicy("version: STSv1\nmode: enforce\nmx: *.example.com\nmx: mail.example.com\nmax_age: 86400\n")
	if mode != "enforce" {
		t.Fatalf("mode = %q", mode)
	}
	if len(mxes) != 2 || maxAge != 86400 {
		t.Fatalf("mxes = %v, maxAge = %d", mxes, maxAge)
	}
}

func TestHostMatchesAny(t *testing.T) {
	cases := []struct {
		host    string
		pattern string
		want    bool
	}{
		{"mail.example.com", "mail.example.com", true},
		{"mail.example.com.", "mail.example.com.", true},
		{"a.example.com", "*.example.com", true},
		{"example.com", "*.example.com", true},
		{"example.net", "*.example.com", false},
	}
	for _, tc := range cases {
		if got := hostMatchesAny(tc.host, []string{tc.pattern}); got != tc.want {
			t.Errorf("hostMatchesAny(%q, %q) = %v", tc.host, tc.pattern, got)
		}
	}
}

func TestPassChecksHaveNoFix(t *testing.T) {
	ch := mk("x", "spf", "title", model.StatusPass, "ok", "do something")
	if ch.Fix != "" {
		t.Fatalf("pass check carries fix %q", ch.Fix)
	}
	ch = mk("y", "spf", "title", model.StatusWarn, "warn", "do something")
	if ch.Fix == "" {
		t.Fatal("warn check lost its fix")
	}
}

func TestGrades(t *testing.T) {
	cases := map[int]string{95: "A", 80: "B", 65: "C", 45: "D", 0: "F"}
	for score, want := range cases {
		if got := grade(score); got != want {
			t.Errorf("grade(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestScoreAllFail(t *testing.T) {
	checks := []model.Check{
		{Group: "spf", Status: model.StatusFail},
		{Group: "dkim", Status: model.StatusFail},
		{Group: "dmarc", Status: model.StatusFail},
	}
	score, g, fixes := Score(checks)
	if score != 0 || g != "F" || len(fixes) != 0 {
		t.Fatalf("score=%d grade=%s fixes=%v", score, g, fixes)
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := map[string]bool{
		"8.8.8.8":         true,
		"2606:4700::1":    true,
		"127.0.0.1":       false,
		"10.0.0.1":        false,
		"172.16.0.1":      false,
		"192.168.1.1":     false,
		"169.254.169.254": false,
		"100.64.0.1":      false,
		"0.0.0.0":         false,
		"255.255.255.255": false,
		"::1":             false,
		"fc00::1":         false,
		"fe80::1":         false,
	}
	for raw, want := range cases {
		if got := isPublicIP(net.ParseIP(raw)); got != want {
			t.Errorf("isPublicIP(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestMTASTSRejectsPrivateHost(t *testing.T) {
	f := &fakeResolver{host: map[string][]string{"mta-sts.example.com": {"127.0.0.1"}}}
	c := &Checker{Resolver: f}
	req, err := http.NewRequest(http.MethodGet, "https://mta-sts.example.com/.well-known/mta-sts.txt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.stsHTTPClient().Do(req); err == nil {
		t.Fatal("expected private host to be rejected")
	}
}

func TestSMTPRejectsPrivateMX(t *testing.T) {
	f := &fakeResolver{
		mx:   map[string][]*net.MX{"example.com": {{Host: "mx.example.com.", Pref: 10}}},
		host: map[string][]string{"mx.example.com": {"127.0.0.1"}},
	}
	c := &Checker{Resolver: f, CheckTLS: true}
	out := c.checkMXtls(context.Background(), f.mx["example.com"])
	if len(out) != 1 || out[0].Status != model.StatusFail {
		t.Fatalf("checkMXtls = %+v", out)
	}
	joined := strings.Join(out[0].Details, " ")
	if !strings.Contains(joined, "no public IP") {
		t.Fatalf("details = %v", out[0].Details)
	}
}
