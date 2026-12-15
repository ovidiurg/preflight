package dnsx

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func hdr(name string, qtype uint16) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: qtype, Class: dns.ClassINET, Ttl: 60}
}

func testSystem(t *testing.T) *System {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		switch q.Name {
		case "example.test.":
			switch q.Qtype {
			case dns.TypeTXT:
				m.Answer = append(m.Answer, &dns.TXT{Hdr: hdr(q.Name, dns.TypeTXT), Txt: []string{"v=spf1 -all"}})
			case dns.TypeMX:
				m.Answer = append(m.Answer, &dns.MX{Hdr: hdr(q.Name, dns.TypeMX), Preference: 10, Mx: "mail.example.test."})
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(q.Name, dns.TypeA), A: net.ParseIP("203.0.113.25")})
			}
		case "mail.example.test.":
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(q.Name, dns.TypeA), A: net.ParseIP("203.0.113.25")})
			}
		case "25.113.0.203.in-addr.arpa.":
			if q.Qtype == dns.TypePTR {
				m.Answer = append(m.Answer, &dns.PTR{Hdr: hdr(q.Name, dns.TypePTR), Ptr: "mail.example.test."})
			}
		case "signed.example.":
			switch q.Qtype {
			case dns.TypeDS:
				rr, err := dns.NewRR("signed.example. 60 IN DS 12345 13 2 49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC1234")
				if err == nil {
					m.Answer = append(m.Answer, rr)
				}
			case dns.TypeDNSKEY:
				rr, err := dns.NewRR("signed.example. 60 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")
				if err == nil {
					m.Answer = append(m.Answer, rr)
				}
			}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &System{Servers: []string{pc.LocalAddr().String()}}
}

func TestLookups(t *testing.T) {
	s := testSystem(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	txt, err := s.LookupTXT(ctx, "example.test")
	if err != nil || len(txt) != 1 || txt[0] != "v=spf1 -all" {
		t.Fatalf("LookupTXT = %v, %v", txt, err)
	}
	mx, err := s.LookupMX(ctx, "example.test")
	if err != nil || len(mx) != 1 || mx[0].Host != "mail.example.test." || mx[0].Pref != 10 {
		t.Fatalf("LookupMX = %v, %v", mx, err)
	}
	hosts, err := s.LookupHost(ctx, "example.test")
	if err != nil || len(hosts) != 1 || hosts[0] != "203.0.113.25" {
		t.Fatalf("LookupHost = %v, %v", hosts, err)
	}
	names, err := s.LookupAddr(ctx, "203.0.113.25")
	if err != nil || len(names) != 1 || names[0] != "mail.example.test" {
		t.Fatalf("LookupAddr = %v, %v", names, err)
	}
	missing, err := s.LookupTXT(ctx, "missing.example")
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing TXT = %v, %v", missing, err)
	}
}

func TestRawDSAndDNSKEY(t *testing.T) {
	s := testSystem(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ds, err := s.LookupDS(ctx, "signed.example")
	if err != nil || len(ds) != 1 {
		t.Fatalf("LookupDS = %v, %v", ds, err)
	}
	keys, err := s.LookupDNSKEY(ctx, "signed.example")
	if err != nil || len(keys) != 1 {
		t.Fatalf("LookupDNSKEY = %v, %v", keys, err)
	}
}

func TestParseServers(t *testing.T) {
	got := parseServers("192.0.2.1, 2001:db8::1, 198.51.100.2:5353")
	want := []string{"192.0.2.1:53", "[2001:db8::1]:53", "198.51.100.2:5353"}
	if len(got) != len(want) {
		t.Fatalf("parseServers = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parseServers[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestNewSystemFromEnv(t *testing.T) {
	t.Setenv("PREFLIGHT_DNS", "192.0.2.53")
	s := NewSystem()
	if len(s.Servers) != 1 || s.Servers[0] != "192.0.2.53:53" {
		t.Fatalf("Servers = %v", s.Servers)
	}
}

func TestHasTXT(t *testing.T) {
	records := []string{"v=spf1 -all", "other-txt-record=abc"}
	if !HasTXT(records, "V=SPF1") {
		t.Fatal("expected case-insensitive match")
	}
	if HasTXT(records, "v=dmarc1") {
		t.Fatal("unexpected match")
	}
}

func TestIsNotFound(t *testing.T) {
	if !IsNotFound(&net.DNSError{IsNotFound: true}) {
		t.Fatal("expected IsNotFound")
	}
	if IsNotFound(errors.New("boom")) {
		t.Fatal("unexpected IsNotFound")
	}
}
