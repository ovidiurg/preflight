package dnsx

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Resolver is the subset of DNS operations the checks need.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
	LookupDS(ctx context.Context, name string) ([]string, error)
	LookupDNSKEY(ctx context.Context, name string) ([]string, error)
}

// System queries recursive resolvers directly with miekg/dns. It does not use
// local hostname mappings: the service checks public DNS data, and a host
// entry must not shadow a domain's real records.
type System struct {
	Servers []string
}

// NewSystem returns a resolver using PREFLIGHT_DNS (comma-separated), or the
// system's configured upstream resolvers.
func NewSystem() *System {
	servers := parseServers(envServers())
	if len(servers) == 0 {
		for _, path := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
			cfg, err := dns.ClientConfigFromFile(path)
			if err != nil || len(cfg.Servers) == 0 {
				continue
			}
			port := cfg.Port
			if port == "" {
				port = "53"
			}
			for _, s := range cfg.Servers {
				servers = append(servers, net.JoinHostPort(s, port))
			}
			break
		}
	}
	if len(servers) == 0 {
		servers = []string{"127.0.0.53:53"}
	}
	return &System{Servers: servers}
}

func envServers() string {
	return strings.TrimSpace(os.Getenv("PREFLIGHT_DNS"))
}

func parseServers(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(p); err != nil {
			p = net.JoinHostPort(p, "53")
		}
		out = append(out, p)
	}
	return out
}

func (s *System) LookupTXT(ctx context.Context, name string) ([]string, error) {
	resp, err := s.exchange(ctx, name, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	var out []string
	for _, rr := range resp.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

func (s *System) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	resp, err := s.exchange(ctx, name, dns.TypeMX)
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	var out []*net.MX
	for _, rr := range resp.Answer {
		if mx, ok := rr.(*dns.MX); ok {
			out = append(out, &net.MX{Host: mx.Mx, Pref: mx.Preference})
		}
	}
	return out, nil
}

func (s *System) LookupHost(ctx context.Context, name string) ([]string, error) {
	var out []string
	var firstErr error
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp, err := s.exchange(ctx, name, qtype)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if resp.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			switch t := rr.(type) {
			case *dns.A:
				out = append(out, t.A.String())
			case *dns.AAAA:
				out = append(out, t.AAAA.String())
			}
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

func (s *System) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	rev, err := dns.ReverseAddr(addr)
	if err != nil {
		return nil, err
	}
	resp, err := s.exchange(ctx, rev, dns.TypePTR)
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	var out []string
	for _, rr := range resp.Answer {
		if ptr, ok := rr.(*dns.PTR); ok {
			out = append(out, strings.TrimSuffix(ptr.Ptr, "."))
		}
	}
	return out, nil
}

func (s *System) LookupCNAME(ctx context.Context, name string) (string, error) {
	resp, err := s.exchange(ctx, name, dns.TypeCNAME)
	if err != nil {
		return "", err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return "", nil
	}
	for _, rr := range resp.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			return strings.TrimSuffix(cname.Target, "."), nil
		}
	}
	return "", nil
}

func (s *System) LookupDS(ctx context.Context, name string) ([]string, error) {
	return s.lookupRR(ctx, name, dns.TypeDS)
}

func (s *System) LookupDNSKEY(ctx context.Context, name string) ([]string, error) {
	return s.lookupRR(ctx, name, dns.TypeDNSKEY)
}

func (s *System) lookupRR(ctx context.Context, name string, qtype uint16) ([]string, error) {
	resp, err := s.exchange(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, nil
	}
	out := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		switch rr.(type) {
		case *dns.DS, *dns.DNSKEY:
			out = append(out, rr.String())
		}
	}
	return out, nil
}

func (s *System) exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, true)
	m.RecursionDesired = true

	var lastErr error
	for _, server := range s.Servers {
		udp := &dns.Client{Net: "udp", Timeout: 4 * time.Second}
		resp, _, err := udp.ExchangeContext(ctx, m, server)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Truncated {
			tcp := &dns.Client{Net: "tcp", Timeout: 6 * time.Second}
			resp, _, err = tcp.ExchangeContext(ctx, m, server)
			if err != nil {
				lastErr = err
				continue
			}
		}
		if resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError {
			return resp, nil
		}
		lastErr = fmt.Errorf("dns rcode %s", dns.RcodeToString[resp.Rcode])
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("dns query failed")
	}
	return nil, lastErr
}

// IsNotFound reports whether an error means the name simply does not exist.
func IsNotFound(err error) bool {
	if err == nil {
		return false
	}
	var de *net.DNSError
	if ok := asDNSError(err, &de); ok {
		return de.IsNotFound
	}
	return false
}

func asDNSError(err error, target **net.DNSError) bool {
	for err != nil {
		if e, ok := err.(*net.DNSError); ok {
			*target = e
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func HasTXT(records []string, prefix string) bool {
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}
