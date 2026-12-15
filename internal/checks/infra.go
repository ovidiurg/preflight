package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"

	"preflight/internal/model"
)

func (c *Checker) runInfra(ctx context.Context, domain string, ips []string) []model.Check {
	var out []model.Check

	mxs, err := c.Resolver.LookupMX(ctx, domain)
	if err != nil || len(mxs) == 0 {
		out = append(out, mk("dns.mx", "infra", "MX records", model.StatusWarn,
			"no MX record (domain may not receive mail)", "add MX records if the domain receives mail"))
	} else if len(mxs) == 1 && strings.TrimSpace(mxs[0].Host) == "." {
		out = append(out, mk("dns.mx", "infra", "MX records", model.StatusInfo,
			"null MX (domain explicitly does not accept mail)", ""))
	} else {
		var hosts, unresolved []string
		for _, mx := range mxs {
			h := strings.TrimSuffix(mx.Host, ".")
			hosts = append(hosts, fmt.Sprintf("%d %s", mx.Pref, h))
			if addrs, err := c.Resolver.LookupHost(ctx, h); err != nil || len(addrs) == 0 {
				unresolved = append(unresolved, h)
			}
		}
		status := model.StatusPass
		msg := fmt.Sprintf("%d MX host(s)", len(mxs))
		if len(unresolved) > 0 {
			status = model.StatusFail
			msg = "MX host(s) do not resolve: " + strings.Join(unresolved, ", ")
		}
		ch := mk("dns.mx", "infra", "MX records", status, msg,
			"point MX records at hosts with A/AAAA records")
		for _, h := range hosts {
			addDetail(&ch, h)
		}
		out = append(out, ch)
	}

	out = append(out, c.checkPTR(ctx, ips)...)
	if c.CheckTLS && len(mxs) > 0 && !(len(mxs) == 1 && strings.TrimSpace(mxs[0].Host) == ".") {
		out = append(out, c.checkMXtls(ctx, mxs)...)
	}
	return out
}

func (c *Checker) checkPTR(ctx context.Context, ips []string) []model.Check {
	if len(ips) == 0 {
		return nil
	}
	var details []string
	status := model.StatusPass
	for _, ipStr := range ips {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			details = append(details, ipStr+": invalid IP")
			status = model.StatusWarn
			continue
		}
		names, err := c.Resolver.LookupAddr(ctx, ip.String())
		if err != nil || len(names) == 0 {
			details = append(details, ipStr+": no PTR")
			status = model.StatusFail
			continue
		}
		name := strings.TrimSuffix(names[0], ".")
		addrs, err := c.Resolver.LookupHost(ctx, name)
		ok := false
		for _, a := range addrs {
			if net.ParseIP(a).Equal(ip) {
				ok = true
				break
			}
		}
		if !ok {
			details = append(details, ipStr+": PTR "+name+" does not forward-confirm")
			status = model.StatusFail
		} else {
			details = append(details, ipStr+": "+name)
		}
	}
	ch := mk("dns.ptr", "infra", "Reverse DNS", status,
		"forward-confirmed PTR", "set a PTR whose forward lookup returns the same IP")
	ch.Details = details
	return []model.Check{ch}
}

func (c *Checker) checkMXtls(ctx context.Context, mxs []*net.MX) []model.Check {
	status := model.StatusPass
	msg := "STARTTLS available on MX hosts"
	ch := mk("tls.mx", "infra", "MX TLS", status, msg, "enable STARTTLS with a valid certificate")
	count := 0
	for _, mx := range mxs {
		if count >= 2 {
			break
		}
		host := strings.TrimSuffix(mx.Host, ".")
		if host == "" || host == "." {
			continue
		}
		count++
		ips, err := c.publicHostIPs(ctx, host)
		if err != nil {
			addDetail(&ch, host+": "+err.Error())
			status = model.StatusFail
			continue
		}
		conn, err := dialPublic(ctx, ips, "25")
		if err != nil {
			addDetail(&ch, host+": connect failed")
			status = model.StatusWarn
			continue
		}
		client, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			addDetail(&ch, host+": smtp handshake failed")
			status = model.StatusWarn
			continue
		}
		if err := client.Hello("preflight.local"); err != nil {
			addDetail(&ch, host+": HELO failed")
		}
		tlsErr := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		if tlsErr != nil {
			addDetail(&ch, host+": STARTTLS failed: "+tlsErr.Error())
			status = model.StatusFail
		} else if state, ok := client.TLSConnectionState(); ok {
			addDetail(&ch, fmt.Sprintf("%s: %s", host, tlsVersion(state.Version)))
			if state.Version < tls.VersionTLS12 {
				status = model.StatusFail
			}
		}
		_ = client.Quit()
		_ = client.Close()
	}
	ch.Status = status
	if status != model.StatusPass {
		ch.Message = "STARTTLS problems on MX hosts"
	}
	return []model.Check{ch}
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}
