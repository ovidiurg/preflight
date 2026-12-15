package checks

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"preflight/internal/dnsx"
	"preflight/internal/model"
)

type spfMechanism struct {
	qual byte
	name string
	arg  string
	cidr int
	raw  string
}

type spfEval struct {
	res     dnsx.Resolver
	lookups int
	voids   int
	visited map[string]bool
}

func (c *Checker) runSPF(ctx context.Context, domain string, ips []string) []model.Check {
	var out []model.Check
	txts, err := c.Resolver.LookupTXT(ctx, domain)
	if err != nil {
		out = append(out, mk("spf.record", "spf", "SPF record", model.StatusFail,
			"TXT lookup failed: "+err.Error(), "publish a v=spf1 TXT record"))
		return out
	}
	var records []string
	for _, t := range txts {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			records = append(records, strings.TrimSpace(t))
		}
	}
	switch len(records) {
	case 0:
		out = append(out, mk("spf.record", "spf", "SPF record", model.StatusFail,
			"no v=spf1 TXT record found", `add e.g. "v=spf1 mx -all"`))
		return out
	case 1:
		out = append(out, mk("spf.record", "spf", "SPF record", model.StatusPass,
			"one SPF record published", ""))
	default:
		out = append(out, mk("spf.record", "spf", "SPF record", model.StatusFail,
			fmt.Sprintf("%d SPF records found", len(records)), "keep exactly one v=spf1 record"))
		return out
	}

	record := records[0]
	stats := spfStats(ctx, c.Resolver, domain, record, 0, map[string]bool{})
	lookups, allQual := stats.lookups, stats.allQual

	lookupStatus := model.StatusPass
	lookupMsg := fmt.Sprintf("%d DNS lookups", lookups)
	if lookups > 10 {
		lookupStatus = model.StatusFail
		lookupMsg = fmt.Sprintf("%d DNS lookups, limit is 10", lookups)
	} else if lookups >= 8 {
		lookupStatus = model.StatusWarn
	}
	ch := mk("spf.lookups", "spf", "SPF lookup budget", lookupStatus, lookupMsg,
		"reduce include:/a/mx mechanisms; flatten providers you no longer use")
	addDetail(&ch, record)
	out = append(out, ch)

	switch allQual {
	case '-':
		out = append(out, mk("spf.all", "spf", "SPF all", model.StatusPass, "-all rejects unauthorized senders", ""))
	case '~':
		out = append(out, mk("spf.all", "spf", "SPF all", model.StatusWarn, "~all only soft-fails unauthorized senders", "move to -all once the sender list is complete"))
	case '?', 0:
		out = append(out, mk("spf.all", "spf", "SPF all", model.StatusWarn, "neutral/missing all", "end the record with -all"))
	default:
		out = append(out, mk("spf.all", "spf", "SPF all", model.StatusFail, "+all authorizes every sender", "replace +all with -all"))
	}

	if len(ips) > 0 {
		e := &spfEval{res: c.Resolver, visited: map[string]bool{}}
		var authorized, failures, warnings []string
		for _, ipStr := range ips {
			ip := net.ParseIP(strings.TrimSpace(ipStr))
			if ip == nil {
				warnings = append(warnings, ipStr+": invalid IP")
				continue
			}
			res, matched, err := e.eval(ctx, domain, record, ip, 0)
			if err != nil {
				warnings = append(warnings, ipStr+": "+err.Error())
				continue
			}
			switch res {
			case "pass":
				authorized = append(authorized, ipStr+": pass ("+matched+")")
			case "fail":
				failures = append(failures, ipStr+": fail ("+matched+")")
			case "softfail":
				warnings = append(warnings, ipStr+": softfail ("+matched+")")
			default:
				warnings = append(warnings, ipStr+": "+res+" ("+matched+")")
			}
		}
		status := model.StatusPass
		msg := "sending IPs are authorized"
		if len(failures) > 0 {
			status = model.StatusFail
			msg = strings.Join(failures, ", ")
		} else if len(warnings) > 0 {
			status = model.StatusWarn
			msg = strings.Join(warnings, ", ")
		}
		ch := mk("spf.ip", "spf", "Sending IP authorization", status, msg,
			"add the sending IPs to the SPF record or remove them from the sender")
		for _, a := range authorized {
			addDetail(&ch, a)
		}
		ch.Details = append(ch.Details, fmt.Sprintf("%d lookups, %d void lookups during evaluation", e.lookups, e.voids))
		out = append(out, ch)
	}

	return out
}

type spfStat struct {
	lookups int
	allQual byte
}

func spfStats(ctx context.Context, res dnsx.Resolver, domain, record string, depth int, visited map[string]bool) spfStat {
	var st spfStat
	if depth > 6 || visited[domain] {
		return st
	}
	visited[domain] = true
	defer delete(visited, domain)
	terms, allQual := parseSPF(record)
	st.allQual = allQual
	var redirect string
	for _, m := range terms {
		switch m.name {
		case "include":
			st.lookups++
			txts, err := res.LookupTXT(ctx, m.arg)
			if err != nil {
				continue
			}
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					sub := spfStats(ctx, res, m.arg, strings.TrimSpace(t), depth+1, visited)
					st.lookups += sub.lookups
					break
				}
			}
		case "a", "mx", "ptr", "exists":
			st.lookups++
		case "redirect":
			redirect = m.arg
		}
	}
	if redirect != "" {
		st.lookups++
		txts, err := res.LookupTXT(ctx, redirect)
		if err == nil {
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					sub := spfStats(ctx, res, redirect, strings.TrimSpace(t), depth+1, visited)
					st.lookups += sub.lookups
					if st.allQual == 0 {
						st.allQual = sub.allQual
					}
					break
				}
			}
		}
	}
	return st
}

func parseSPF(record string) ([]spfMechanism, byte) {
	fields := strings.Fields(record)
	var out []spfMechanism
	var allQual byte
	for _, f := range fields[1:] {
		m := spfMechanism{qual: '+', raw: f}
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case '+', '-', '~', '?':
			m.qual = f[0]
			f = f[1:]
		}
		if f == "all" {
			allQual = m.qual
		}
		name := f
		arg := ""
		if i := strings.IndexByte(f, ':'); i >= 0 {
			name = f[:i]
			arg = f[i+1:]
		}
		if i := strings.IndexByte(name, '/'); i >= 0 {
			if n, err := strconv.Atoi(name[i+1:]); err == nil {
				m.cidr = n
			}
			name = name[:i]
		}
		if i := strings.IndexByte(arg, '/'); i >= 0 {
			if n, err := strconv.Atoi(arg[i+1:]); err == nil {
				m.cidr = n
			}
			arg = arg[:i]
		}
		if i := strings.IndexByte(name, '='); i >= 0 {
			arg = name[i+1:]
			name = name[:i]
		}
		m.name = strings.ToLower(name)
		m.arg = arg
		out = append(out, m)
	}
	return out, allQual
}

func (e *spfEval) eval(ctx context.Context, domain, record string, ip net.IP, depth int) (string, string, error) {
	if depth > 8 {
		return "permerror", "include depth", fmt.Errorf("include depth exceeded")
	}
	if e.visited[domain] {
		return "permerror", "loop", fmt.Errorf("include loop at %s", domain)
	}
	e.visited[domain] = true
	defer delete(e.visited, domain)

	terms, _ := parseSPF(record)
	for _, m := range terms {
		if e.lookups > 10 {
			return "permerror", "lookup limit", fmt.Errorf("SPF lookup limit exceeded")
		}
		matched := false
		switch m.name {
		case "all":
			return qualResult(m.qual), "all", nil
		case "ip4", "ip6":
			matched = ipMatches(ip, m.arg, m.cidr)
		case "a":
			e.lookups++
			host := m.arg
			if host == "" {
				host = domain
			}
			addrs, err := e.res.LookupHost(ctx, host)
			if err != nil || len(addrs) == 0 {
				e.voids++
				continue
			}
			for _, a := range addrs {
				if ipMatches(ip, a, m.cidr) {
					matched = true
					break
				}
			}
		case "mx":
			e.lookups++
			host := m.arg
			if host == "" {
				host = domain
			}
			mxs, err := e.res.LookupMX(ctx, host)
			if err != nil || len(mxs) == 0 {
				e.voids++
				continue
			}
			for _, mx := range mxs {
				addrs, err := e.res.LookupHost(ctx, strings.TrimSuffix(mx.Host, "."))
				if err != nil {
					continue
				}
				for _, a := range addrs {
					if ipMatches(ip, a, m.cidr) {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
		case "ptr":
			e.lookups++
			names, err := e.res.LookupAddr(ctx, ip.String())
			if err != nil || len(names) == 0 {
				e.voids++
				continue
			}
			want := m.arg
			if want == "" {
				want = domain
			}
			for _, n := range names {
				n = strings.TrimSuffix(strings.ToLower(n), ".")
				if n == want || strings.HasSuffix(n, "."+want) {
					matched = true
					break
				}
			}
		case "exists":
			e.lookups++
			addrs, err := e.res.LookupHost(ctx, m.arg)
			if err != nil || len(addrs) == 0 {
				e.voids++
				continue
			}
			matched = true
		case "include":
			e.lookups++
			txts, err := e.res.LookupTXT(ctx, m.arg)
			if err != nil || len(txts) == 0 {
				e.voids++
				continue
			}
			var inc string
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					inc = strings.TrimSpace(t)
					break
				}
			}
			if inc == "" {
				e.voids++
				continue
			}
			res, _, err := e.eval(ctx, m.arg, inc, ip, depth+1)
			if err != nil {
				return res, "include:" + m.arg, err
			}
			if res == "pass" {
				matched = true
			}
		case "redirect":
			// handled after the loop
		default:
			continue
		}
		if matched {
			return qualResult(m.qual), m.raw, nil
		}
	}
	for _, m := range terms {
		if m.name == "redirect" {
			e.lookups++
			txts, err := e.res.LookupTXT(ctx, m.arg)
			if err != nil || len(txts) == 0 {
				e.voids++
				return "permerror", "redirect", fmt.Errorf("redirect target has no SPF")
			}
			for _, t := range txts {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
					return e.eval(ctx, m.arg, strings.TrimSpace(t), ip, depth+1)
				}
			}
			return "permerror", "redirect", fmt.Errorf("redirect target has no SPF")
		}
	}
	return "neutral", "", nil
}

func qualResult(q byte) string {
	switch q {
	case '-':
		return "fail"
	case '~':
		return "softfail"
	case '?':
		return "neutral"
	default:
		return "pass"
	}
}

func ipMatches(ip net.IP, spec string, cidr int) bool {
	if spec == "" || ip == nil {
		return false
	}
	if strings.Contains(spec, "/") {
		if _, n, err := net.ParseCIDR(spec); err == nil {
			ones, _ := n.Mask.Size()
			cidr = ones
			spec = strings.Split(spec, "/")[0]
		}
	}
	target := net.ParseIP(spec)
	if target == nil {
		return false
	}
	if ip.To4() != nil && target.To4() != nil {
		target = target.To4()
		ip = ip.To4()
		if cidr == 0 {
			cidr = 32
		}
	} else if cidr == 0 {
		cidr = 128
	}
	network := net.IPNet{IP: target.Mask(net.CIDRMask(cidr, len(target)*8)), Mask: net.CIDRMask(cidr, len(target)*8)}
	return network.Contains(ip)
}
