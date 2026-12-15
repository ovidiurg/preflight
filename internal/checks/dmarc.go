package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"preflight/internal/model"
)

type dmarcRecord struct {
	domain string
	tags   map[string]string
	raw    string
}

func (c *Checker) runDMARC(ctx context.Context, domain string) []model.Check {
	var out []model.Check
	rec, count, err := c.lookupDMARC(ctx, domain)
	if err != nil {
		out = append(out, mk("dmarc.record", "dmarc", "DMARC record", model.StatusFail,
			"DMARC lookup failed: "+err.Error(), "publish a v=DMARC1 TXT record at _dmarc."+domain))
		return out
	}
	if count == 0 {
		// try the organizational domain
		if org, e := publicsuffix.EffectiveTLDPlusOne(domain); e == nil && org != domain {
			rec2, count2, err2 := c.lookupDMARC(ctx, org)
			if err2 == nil && count2 == 1 {
				out = append(out, mk("dmarc.record", "dmarc", "DMARC record", model.StatusWarn,
					"no record at _dmarc."+domain+"; using organizational policy at "+org,
					"add a DMARC record for this subdomain if it sends mail"))
				return c.dmarcPolicyChecks(out, rec2, true)
			}
		}
		out = append(out, mk("dmarc.record", "dmarc", "DMARC record", model.StatusFail,
			"no DMARC record found", "publish v=DMARC1; p=none; rua=mailto:dmarc@"+domain+" and move to p=reject"))
		return out
	}
	if count > 1 {
		out = append(out, mk("dmarc.record", "dmarc", "DMARC record", model.StatusFail,
			fmt.Sprintf("%d DMARC records found at _dmarc.%s", count, domain), "keep exactly one DMARC record"))
		return out
	}
	out = append(out, mk("dmarc.record", "dmarc", "DMARC record", model.StatusPass,
		"one DMARC record published", ""))
	return c.dmarcPolicyChecks(out, rec, false)
}

func (c *Checker) lookupDMARC(ctx context.Context, domain string) (dmarcRecord, int, error) {
	txts, err := c.Resolver.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		return dmarcRecord{}, 0, err
	}
	var records []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=dmarc1") {
			records = append(records, strings.TrimSpace(t))
		}
	}
	if len(records) == 0 {
		return dmarcRecord{}, 0, nil
	}
	return dmarcRecord{domain: domain, tags: parseTags(records[0]), raw: records[0]}, len(records), nil
}

func (c *Checker) dmarcPolicyChecks(out []model.Check, rec dmarcRecord, inherited bool) []model.Check {
	p := strings.ToLower(rec.tags["p"])
	sp := strings.ToLower(rec.tags["sp"])
	status := model.StatusPass
	msg := "p=" + p
	fix := ""
	switch p {
	case "reject":
	case "quarantine":
		status = model.StatusWarn
		msg = "p=quarantine (not reject)"
		fix = "move to p=reject once reports look clean"
	case "none":
		status = model.StatusWarn
		msg = "p=none (monitoring only, no enforcement)"
		fix = "move to p=quarantine, then p=reject"
	case "":
		status = model.StatusFail
		msg = "missing required p="
		fix = "add p=none|quarantine|reject"
	default:
		status = model.StatusFail
		msg = "invalid p=" + p
		fix = "use p=none, p=quarantine or p=reject"
	}
	if inherited {
		msg += " (organizational domain " + rec.domain + ")"
	}
	out = append(out, mk("dmarc.policy", "dmarc", "DMARC policy", status, msg, fix))

	if pct := strings.TrimSpace(rec.tags["pct"]); pct != "" {
		if n, err := strconv.Atoi(pct); err != nil || n < 0 || n > 100 {
			out = append(out, mk("dmarc.pct", "dmarc", "DMARC pct", model.StatusFail,
				"invalid pct="+pct, "use pct=100"))
		} else if n < 100 {
			out = append(out, mk("dmarc.pct", "dmarc", "DMARC pct", model.StatusWarn,
				fmt.Sprintf("pct=%d (only part of the mail is covered)", n), "raise to pct=100"))
		}
	}
	if sp != "" {
		rank := map[string]int{"none": 0, "quarantine": 1, "reject": 2}
		if rank[sp] < rank[p] && rank[p] > 0 {
			out = append(out, mk("dmarc.sp", "dmarc", "DMARC subdomain policy", model.StatusWarn,
				"sp="+sp+" is weaker than p="+p, "align sp with p"))
		}
	}
	for _, tag := range []string{"adkim", "aspf"} {
		if v := strings.ToLower(rec.tags[tag]); v != "" && v != "r" && v != "s" {
			out = append(out, mk("dmarc."+tag, "dmarc", "DMARC "+tag, model.StatusFail,
				"invalid "+tag+"="+v, "use r (relaxed) or s (strict)"))
		}
	}

	rua := rec.tags["rua"]
	if strings.TrimSpace(rua) == "" {
		out = append(out, mk("dmarc.reporting", "dmarc", "DMARC reporting", model.StatusWarn,
			"no rua= aggregate report address", "add rua=mailto:dmarc@"+rec.domain))
	} else {
		out = append(out, mk("dmarc.reporting", "dmarc", "DMARC reporting", model.StatusPass,
			"rua= configured", ""))
		for _, uri := range strings.Split(rua, ",") {
			uri = strings.TrimSpace(uri)
			if uri != "" && !strings.HasPrefix(strings.ToLower(uri), "mailto:") {
				addDetail(&out[len(out)-1], "unsupported rua URI: "+uri)
			}
		}
	}
	addDetail(&out[len(out)-1], rec.raw)
	return out
}
