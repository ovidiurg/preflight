package checks

import (
	"context"
	"net"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"preflight/internal/dnsx"
	"preflight/internal/model"
)

// Checker runs all domain checks against a resolver.
type Checker struct {
	Resolver dnsx.Resolver
	CheckTLS bool
}

// New returns a checker with a bounded TLS probe.
func New(r dnsx.Resolver) *Checker {
	return &Checker{Resolver: r, CheckTLS: true}
}

// Run produces a report for the domain.
func (c *Checker) Run(ctx context.Context, req model.PreflightRequest) model.Report {
	domain := NormalizeDomain(req.Domain)
	report := model.Report{Domain: domain, CheckedAt: time.Now().UTC()}
	if domain == "" {
		report.Checks = []model.Check{{
			ID: "domain.valid", Group: "domain", Title: "Domain",
			Status: model.StatusFail, Message: "invalid or empty domain",
		}}
		report.Grade = "F"
		return report
	}

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var all []model.Check
	all = append(all, c.runSPF(ctx, domain, req.SendingIPs)...)
	all = append(all, c.runDKIM(ctx, domain, req.Selectors)...)
	all = append(all, c.runDMARC(ctx, domain)...)
	all = append(all, c.runMTASTS(ctx, domain)...)
	all = append(all, c.runTLSRPT(ctx, domain)...)
	all = append(all, c.runInfra(ctx, domain, req.SendingIPs)...)
	all = append(all, c.runDNSSEC(ctx, domain)...)
	all = append(all, c.runBIMI(ctx, domain)...)
	all = append(all, c.runDNSBL(ctx, domain, req.SendingIPs)...)

	report.Checks = all
	report.Score, report.Grade, report.Recommendations = Score(all)
	return report
}

// NormalizeDomain lowercases and trims a domain, rejecting obvious junk.
func NormalizeDomain(d string) string {
	d = strings.TrimSpace(strings.TrimSuffix(d, "."))
	if d == "" || len(d) > 253 {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(d)
	if err != nil {
		return ""
	}
	d = strings.ToLower(ascii)
	if strings.ContainsAny(d, " /\\@_") {
		return ""
	}
	if net.ParseIP(d) != nil {
		return ""
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return ""
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
		for _, r := range l {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return ""
		}
	}
	return d
}

func mk(id, group, title, status, msg, fix string) model.Check {
	if status == model.StatusPass {
		fix = ""
	}
	return model.Check{ID: id, Group: group, Title: title, Status: status, Message: msg, Fix: fix}
}

func addDetail(ch *model.Check, d string) {
	if d != "" {
		ch.Details = append(ch.Details, d)
	}
}
