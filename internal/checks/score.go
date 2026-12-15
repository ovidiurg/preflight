package checks

import (
	"fmt"
	"strings"

	"preflight/internal/model"
)

var groupWeight = map[string]float64{
	"spf":     25,
	"dkim":    25,
	"dmarc":   30,
	"mta-sts": 5,
	"tls-rpt": 3,
	"infra":   7,
	"dnssec":  3,
	"bimi":    2,
	"dnsbl":   0,
}

func statusRatio(s string) float64 {
	switch s {
	case model.StatusPass, model.StatusInfo:
		return 1
	case model.StatusWarn:
		return 0.5
	default:
		return 0
	}
}

// Score computes a 0-100 score, a letter grade and the fix list.
func Score(checks []model.Check) (int, string, []string) {
	counts := map[string]int{}
	ratios := map[string]float64{}
	seen := map[string]bool{}
	var fixes []string

	for _, c := range checks {
		if _, ok := groupWeight[c.Group]; !ok {
			continue
		}
		counts[c.Group]++
		ratios[c.Group] += statusRatio(c.Status)
		if (c.Status == model.StatusFail || c.Status == model.StatusWarn) && c.Fix != "" && !seen[c.Fix] {
			seen[c.Fix] = true
			fixes = append(fixes, c.Fix)
		}
	}

	total := 0.0
	weighted := 0.0
	for g, w := range groupWeight {
		n := counts[g]
		if n == 0 {
			continue
		}
		total += w
		weighted += w * (ratios[g] / float64(n))
	}
	score := 0
	if total > 0 {
		score = int(weighted/total*100 + 0.5)
	}
	return score, grade(score), fixes
}

func grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	default:
		return "F"
	}
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return strings.Join(out, "; ")
}

func pct(n, d int) string {
	if d == 0 {
		return "0%"
	}
	return fmt.Sprintf("%d%%", n*100/d)
}
