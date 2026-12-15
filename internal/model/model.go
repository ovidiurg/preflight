package model

import "time"

const (
	StatusPass = "pass"
	StatusWarn = "warn"
	StatusFail = "fail"
	StatusInfo = "info"
)

// Check is one individual verification result.
type Check struct {
	ID      string   `json:"id"`
	Group   string   `json:"group"`
	Title   string   `json:"title"`
	Status  string   `json:"status"`
	Message string   `json:"message,omitempty"`
	Fix     string   `json:"fix,omitempty"`
	Details []string `json:"details,omitempty"`
}

// Report is the complete result for one domain.
type Report struct {
	Domain          string    `json:"domain"`
	Score           int       `json:"score"`
	Grade           string    `json:"grade"`
	Checks          []Check   `json:"checks"`
	Recommendations []string  `json:"recommendations,omitempty"`
	CheckedAt       time.Time `json:"checked_at"`
	Cached          bool      `json:"cached"`
}

// PreflightRequest is the POST /v1/preflight body.
type PreflightRequest struct {
	Domain     string   `json:"domain"`
	Selectors  []string `json:"dkim_selectors,omitempty"`
	SendingIPs []string `json:"sending_ips,omitempty"`
	CheckTLS   *bool    `json:"check_tls,omitempty"`
}
