package checks

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"preflight/internal/model"
)

func (c *Checker) runMTASTS(ctx context.Context, domain string) []model.Check {
	var out []model.Check
	txts, err := c.Resolver.LookupTXT(ctx, "_mta-sts."+domain)
	var record string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=stsv1") {
			record = strings.TrimSpace(t)
			break
		}
	}
	if err != nil || record == "" {
		out = append(out, mk("mta-sts.record", "mta-sts", "MTA-STS", model.StatusWarn,
			"no MTA-STS policy", "publish _mta-sts TXT and a policy at https://mta-sts."+domain))
		return out
	}
	out = append(out, mk("mta-sts.record", "mta-sts", "MTA-STS record", model.StatusPass,
		"MTA-STS TXT published", ""))

	client := c.stsHTTPClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://mta-sts."+domain+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		out = append(out, mk("mta-sts.policy", "mta-sts", "MTA-STS policy", model.StatusFail,
			"cannot build policy request", "serve the policy over HTTPS"))
		return out
	}
	resp, err := client.Do(req)
	if err != nil {
		out = append(out, mk("mta-sts.policy", "mta-sts", "MTA-STS policy", model.StatusFail,
			"policy fetch failed: "+err.Error(), "serve https://mta-sts."+domain+"/.well-known/mta-sts.txt"))
		return out
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode != http.StatusOK {
		out = append(out, mk("mta-sts.policy", "mta-sts", "MTA-STS policy", model.StatusFail,
			fmt.Sprintf("policy returned HTTP %d", resp.StatusCode), "serve the policy with HTTP 200"))
		return out
	}
	mode, mxes, maxAge := parseSTSPolicy(string(body))
	status := model.StatusPass
	msg := "mode=" + mode
	fix := ""
	switch mode {
	case "enforce":
	case "testing":
		status = model.StatusWarn
		msg = "mode=testing (not enforced)"
		fix = "move to mode=enforce"
	default:
		status = model.StatusFail
		msg = "invalid/missing mode"
		fix = "use mode=enforce"
	}
	if maxAge > 0 && maxAge < 86400 {
		status = model.StatusWarn
		msg += fmt.Sprintf(", max_age=%d", maxAge)
	}
	out = append(out, mk("mta-sts.policy", "mta-sts", "MTA-STS policy", status, msg, fix))

	mxs, _ := c.Resolver.LookupMX(ctx, domain)
	if len(mxs) > 0 && len(mxes) > 0 {
		real := map[string]bool{}
		for _, mx := range mxs {
			real[strings.ToLower(strings.TrimSuffix(mx.Host, "."))] = true
		}
		var missing []string
		for mx := range real {
			if !hostMatchesAny(mx, mxes) {
				missing = append(missing, mx)
			}
		}
		if len(missing) > 0 {
			out = append(out, mk("mta-sts.mx", "mta-sts", "MTA-STS MX match", model.StatusFail,
				"MX hosts not covered by the policy: "+strings.Join(missing, ", "), "add the MX host patterns to the policy"))
		} else {
			out = append(out, mk("mta-sts.mx", "mta-sts", "MTA-STS MX match", model.StatusPass,
				"all MX hosts are covered by the policy", ""))
		}
	}
	return out
}

func hostMatchesAny(host string, patterns []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, pattern := range patterns {
		p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
		if strings.HasPrefix(p, "*.") {
			suffix := p[2:]
			if h == suffix || strings.HasSuffix(h, "."+suffix) {
				return true
			}
			continue
		}
		if h == p {
			return true
		}
	}
	return false
}

func parseSTSPolicy(body string) (string, []string, int64) {
	var mode string
	var mxes []string
	var maxAge int64
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "mode":
			mode = strings.ToLower(v)
		case "mx":
			mxes = append(mxes, v)
		case "max_age":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				maxAge = n
			}
		}
	}
	return mode, mxes, maxAge
}

func (c *Checker) runTLSRPT(ctx context.Context, domain string) []model.Check {
	txts, _ := c.Resolver.LookupTXT(ctx, "_smtp._tls."+domain)
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=tlsrptv1") {
			return []model.Check{mk("tls-rpt.record", "tls-rpt", "TLS-RPT", model.StatusPass,
				"TLS-RPT reporting configured", "")}
		}
	}
	return []model.Check{mk("tls-rpt.record", "tls-rpt", "TLS-RPT", model.StatusWarn,
		"no TLS-RPT record", "publish _smtp._tls TXT v=TLSRPTv1; rua=mailto:tlsrpt@"+domain)}
}
