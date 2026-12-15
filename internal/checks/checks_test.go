package checks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	"preflight/internal/model"
)

type fakeResolver struct {
	txt    map[string][]string
	mx     map[string][]*net.MX
	host   map[string][]string
	addr   map[string][]string
	cname  map[string]string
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
	return f.cname[name], nil
}
func (f *fakeResolver) LookupDS(_ context.Context, name string) ([]string, error) {
	return f.ds[name], nil
}
func (f *fakeResolver) LookupDNSKEY(_ context.Context, name string) ([]string, error) {
	return f.dnskey[name], nil
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		"Example.COM.":       "example.com",
		"münchen.example":    "xn--mnchen-3ya.example",
		"bad_domain.example": "",
		"-bad.example":       "",
		"localhost":          "",
		"":                   "",
	}
	for in, want := range cases {
		if got := NormalizeDomain(in); got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseSPF(t *testing.T) {
	terms, all := parseSPF("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com -all")
	if all != '-' {
		t.Fatalf("all qualifier = %q", all)
	}
	if len(terms) != 3 {
		t.Fatalf("terms = %d", len(terms))
	}
	if terms[0].name != "ip4" || terms[0].cidr != 24 {
		t.Errorf("ip4 term = %+v", terms[0])
	}
	if terms[1].name != "include" || terms[1].arg != "_spf.example.com" {
		t.Errorf("include term = %+v", terms[1])
	}
}

func TestIPMatches(t *testing.T) {
	if !ipMatches(net.ParseIP("192.0.2.5"), "192.0.2.0", 24) {
		t.Error("expected 192.0.2.5 in 192.0.2.0/24")
	}
	if ipMatches(net.ParseIP("198.51.100.1"), "192.0.2.0", 24) {
		t.Error("did not expect 198.51.100.1 in 192.0.2.0/24")
	}
	if !ipMatches(net.ParseIP("2001:db8::1"), "2001:db8::", 32) {
		t.Error("expected IPv6 match")
	}
}

func TestDKIMKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rec := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	k := parseDKIMKey("test", rec)
	if k.bits != 1024 || k.status != model.StatusPass {
		t.Fatalf("key = %+v", k)
	}
	revoked := parseDKIMKey("test", "v=DKIM1; k=rsa; p=")
	if revoked.status != model.StatusFail {
		t.Fatalf("revoked key status = %s", revoked.status)
	}
}

func TestDMARCPolicy(t *testing.T) {
	f := &fakeResolver{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:dmarc@example.com"},
	}}
	c := &Checker{Resolver: f}
	checks := c.runDMARC(context.Background(), "example.com")
	var policy *model.Check
	for i := range checks {
		if checks[i].ID == "dmarc.policy" {
			policy = &checks[i]
		}
	}
	if policy == nil {
		t.Fatal("no dmarc.policy check")
	}
	if policy.Status != model.StatusPass {
		t.Fatalf("policy status = %s (%s)", policy.Status, policy.Message)
	}
}

func TestScore(t *testing.T) {
	checks := []model.Check{
		{Group: "spf", Status: model.StatusPass},
		{Group: "dkim", Status: model.StatusPass},
		{Group: "dmarc", Status: model.StatusPass},
	}
	score, grade, _ := Score(checks)
	if score != 100 || grade != "A" {
		t.Fatalf("score=%d grade=%s", score, grade)
	}
}

func TestDKIMExplicitSelectorHint(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rec := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	f := &fakeResolver{txt: map[string][]string{
		"mail._domainkey.example.com": {rec},
	}}
	c := &Checker{Resolver: f}
	out := c.runDKIM(context.Background(), "example.com", []string{"google"})
	ch := mustFind(t, out, "dkim.record")
	if ch.Status != model.StatusFail {
		t.Fatalf("status = %s", ch.Status)
	}
	if !strings.Contains(ch.Message, "google") {
		t.Fatalf("message = %q", ch.Message)
	}
	hint := false
	for _, d := range ch.Details {
		if strings.Contains(d, "mail") {
			hint = true
		}
	}
	if !hint {
		t.Fatalf("missing discovery hint in %v", ch.Details)
	}
}
