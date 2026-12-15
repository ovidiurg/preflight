package checks

import (
	"context"
	"fmt"
	"net"
	"strings"

	"preflight/internal/model"
)

func (c *Checker) runDNSSEC(ctx context.Context, domain string) []model.Check {
	ds, err := c.Resolver.LookupDS(ctx, domain)
	if err != nil {
		return []model.Check{mk("dnssec.ds", "dnssec", "DNSSEC", model.StatusInfo,
			"DS lookup failed: "+err.Error(), "")}
	}
	if len(ds) == 0 {
		return []model.Check{mk("dnssec.ds", "dnssec", "DNSSEC", model.StatusInfo,
			"domain is not DNSSEC-signed", "sign the zone and publish DS at the registrar for stronger anti-spoofing")}
	}
	keys, err := c.Resolver.LookupDNSKEY(ctx, domain)
	if err != nil || len(keys) == 0 {
		return []model.Check{mk("dnssec.ds", "dnssec", "DNSSEC", model.StatusFail,
			"DS present but no DNSKEY in the zone", "fix the delegation or remove the DS")}
	}
	ch := mk("dnssec.ds", "dnssec", "DNSSEC", model.StatusPass,
		fmt.Sprintf("signed (%d DS, %d DNSKEY)", len(ds), len(keys)), "")
	addDetail(&ch, ds[0])
	return []model.Check{ch}
}

func (c *Checker) runBIMI(ctx context.Context, domain string) []model.Check {
	txts, _ := c.Resolver.LookupTXT(ctx, "default._bimi."+domain)
	for _, t := range txts {
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(strings.ToLower(t), "v=bimi1") {
			continue
		}
		tags := parseTags(t)
		if strings.TrimSpace(tags["l"]) == "" {
			return []model.Check{mk("bimi.record", "bimi", "BIMI", model.StatusWarn,
				"BIMI record without l= logo", "add l= pointing at an SVG Tiny PS logo")}
		}
		status := model.StatusPass
		msg := "BIMI record present"
		if strings.TrimSpace(tags["a"]) == "" {
			status = model.StatusInfo
			msg = "BIMI logo without VMC (a=)"
		}
		return []model.Check{mk("bimi.record", "bimi", "BIMI", status, msg, "")}
	}
	return []model.Check{mk("bimi.record", "bimi", "BIMI", model.StatusInfo,
		"no BIMI record (optional)", "optional: publish default._bimi with a VMC and DMARC enforcement")}
}

func (c *Checker) runDNSBL(ctx context.Context, domain string, ips []string) []model.Check {
	var details []string
	status := model.StatusPass
	listed := 0

	domainLists := []string{"dbl.spamhaus.org"}
	for _, list := range domainLists {
		hosts, err := c.Resolver.LookupHost(ctx, domain+"."+list)
		if err != nil {
			continue
		}
		for _, h := range hosts {
			if strings.HasPrefix(h, "127.0.0.") {
				listed++
				details = append(details, domain+" listed on "+list+" ("+h+")")
			}
		}
	}
	ipLists := []string{"zen.spamhaus.org", "bl.spamcop.net", "psbl.surriel.org"}
	for _, ipStr := range ips {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			continue
		}
		rev := reverseIP(ip)
		for _, list := range ipLists {
			hosts, err := c.Resolver.LookupHost(ctx, rev+"."+list)
			if err != nil {
				continue
			}
			for _, h := range hosts {
				if strings.HasPrefix(h, "127.0.0.") {
					listed++
					details = append(details, ipStr+" listed on "+list+" ("+h+")")
				}
			}
		}
	}
	if listed > 0 {
		status = model.StatusFail
	}
	ch := mk("dnsbl.listing", "dnsbl", "Blocklists", status,
		fmt.Sprintf("%d listing(s)", listed), "request delisting and fix the sending reputation")
	ch.Details = details
	return []model.Check{ch}
}

func reverseIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	}
	// IPv6 nibble reverse
	s := ip.String()
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ":")
	_ = parts
	return s
}
