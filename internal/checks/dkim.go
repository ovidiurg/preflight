package checks

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"

	"preflight/internal/model"
)

var commonSelectors = []string{
	"default", "mail", "dkim", "email", "smtp", "s1", "s2", "k1", "k2",
	"google", "selector1", "selector2", "mandrill", "everest", "test",
	"20230601", "20221208", "20210112", "20200713", "20161025", "20150623",
}

type dkimKey struct {
	selector string
	record   string
	bits     int
	kind     string
	status   string
	message  string
}

func (c *Checker) runDKIM(ctx context.Context, domain string, selectors []string) []model.Check {
	var out []model.Check
	list := cleanSelectors(selectors)
	explicit := len(list) > 0
	if !explicit {
		list = commonSelectors
	}
	seen := map[string]bool{}
	var found []dkimKey

	for _, sel := range list {
		sel = strings.TrimSpace(sel)
		if sel == "" || seen[sel] {
			continue
		}
		seen[sel] = true
		name := sel + "._domainkey." + domain
		txts, err := c.Resolver.LookupTXT(ctx, name)
		if err != nil || len(txts) == 0 {
			continue
		}
		if len(txts) > 1 {
			found = append(found, dkimKey{selector: sel, status: model.StatusFail,
				message: fmt.Sprintf("%s: %d TXT records at the selector", sel, len(txts))})
			continue
		}
		k := parseDKIMKey(sel, txts[0])
		found = append(found, k)
	}

	if len(found) == 0 {
		fix := `pass the DKIM selector that signs this domain, or leave the selector empty to auto-detect`
		if explicit {
			ch := mk("dkim.record", "dkim", "DKIM key", model.StatusFail,
				"no DKIM key at selector(s): "+strings.Join(list, ", "), fix)
			for _, sel := range commonSelectors {
				if seen[sel] {
					continue
				}
				txts, err := c.Resolver.LookupTXT(ctx, sel+"._domainkey."+domain)
				if err != nil || len(txts) != 1 {
					continue
				}
				if k := parseDKIMKey(sel, txts[0]); k.status == model.StatusPass {
					addDetail(&ch, "a working key exists at selector "+sel)
					break
				}
			}
			out = append(out, ch)
		} else {
			out = append(out, mk("dkim.record", "dkim", "DKIM key", model.StatusWarn,
				"no DKIM key found at the common selectors; provide the selector to be sure", fix))
		}
		return out
	}

	best := found[0]
	for _, k := range found {
		if k.status == model.StatusPass {
			best = k
			break
		}
		if best.status != model.StatusPass && k.status == model.StatusWarn {
			best = k
		}
	}

	status := best.status
	msg := best.message
	if status == "" {
		status = model.StatusWarn
	}
	if status == model.StatusFail && !explicit {
		status = model.StatusWarn
		msg = fmt.Sprintf("%s: discovered selector but no active key; pass the signing selector", best.selector)
	}
	if status == model.StatusPass && best.kind == "rsa" && best.bits < 2048 {
		status = model.StatusWarn
		msg = fmt.Sprintf("%s: %d-bit RSA key", best.selector, best.bits)
	}
	ch := mk("dkim.record", "dkim", "DKIM key", status, msg,
		"publish a valid DKIM key; prefer RSA 2048 or Ed25519")
	for _, k := range found {
		detail := k.selector
		if k.kind != "" {
			detail += " (" + k.kind
			if k.bits > 0 {
				detail += fmt.Sprintf(" %d-bit", k.bits)
			}
			detail += ")"
		}
		if k.message != "" && k.selector != best.selector {
			detail += ": " + k.message
		}
		addDetail(&ch, detail)
	}
	out = append(out, ch)

	if status == model.StatusPass {
		out = append(out, mk("dkim.key", "dkim", "DKIM key strength", model.StatusPass,
			fmt.Sprintf("%s: %d-bit %s", best.selector, best.bits, best.kind), ""))
	} else if best.bits > 0 || explicit {
		out = append(out, mk("dkim.key", "dkim", "DKIM key strength", status, msg,
			"rotate to a 2048-bit RSA key or Ed25519"))
	}
	return out
}

func parseDKIMKey(selector, record string) dkimKey {
	k := dkimKey{selector: selector, record: strings.TrimSpace(record), kind: "rsa", status: model.StatusPass}
	tags := parseTags(record)
	if v := tags["v"]; v != "" && !strings.EqualFold(v, "DKIM1") {
		k.status = model.StatusFail
		k.message = selector + ": unsupported v=" + v
		return k
	}
	if kind := tags["k"]; kind != "" {
		k.kind = strings.ToLower(kind)
	}
	if k.kind != "rsa" && k.kind != "ed25519" {
		k.status = model.StatusFail
		k.message = selector + ": unsupported key type " + k.kind
		return k
	}
	p := strings.TrimSpace(tags["p"])
	if p == "" {
		k.status = model.StatusFail
		k.message = selector + ": key revoked (empty p=)"
		return k
	}
	raw, err := base64.StdEncoding.DecodeString(stripSpace(p))
	if err != nil {
		k.status = model.StatusFail
		k.message = selector + ": invalid base64 in p="
		return k
	}
	if k.kind == "rsa" {
		pub, err := x509.ParsePKIXPublicKey(raw)
		if err != nil {
			if pkcs1, err2 := x509.ParsePKCS1PublicKey(raw); err2 == nil {
				pub = pkcs1
			} else {
				k.status = model.StatusFail
				k.message = selector + ": cannot parse RSA key"
				return k
			}
		}
		rsaKey, ok := pub.(*rsa.PublicKey)
		if !ok {
			k.status = model.StatusFail
			k.message = selector + ": key is not RSA"
			return k
		}
		k.bits = rsaKey.N.BitLen()
		if k.bits < 1024 {
			k.status = model.StatusFail
			k.message = fmt.Sprintf("%s: RSA key too small (%d bits)", selector, k.bits)
		}
	} else {
		k.bits = len(raw) * 8
		if len(raw) != 32 {
			k.status = model.StatusFail
			k.message = selector + ": invalid Ed25519 key length"
		}
	}
	if h := strings.ToLower(tags["h"]); strings.Contains(h, "sha1") {
		k.status = model.StatusWarn
		k.message = selector + ": SHA-1 allowed in h="
	}
	return k
}

func cleanSelectors(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseTags(record string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		i := strings.IndexByte(part, '=')
		if i < 0 {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(part[:i]))] = strings.TrimSpace(part[i+1:])
	}
	return out
}

func stripSpace(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
