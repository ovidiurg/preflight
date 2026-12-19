package api

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"preflight/internal/cache"
	"preflight/internal/checks"
	"preflight/internal/model"
)

//go:embed templates/index.html
var tmplFS embed.FS

//go:embed templates/style.css
var styleCSS []byte

const Version = "0.1.0"

type Server struct {
	baseURL    string
	styleHash  string
	checker    *checks.Checker
	cache      *cache.Cache
	tmpl       *template.Template
	limiter    *limiter
	keyLimiter *limiter
	sem        chan struct{}

	mcpMu       sync.Mutex
	mcpSessions map[string]time.Time
}

func New(baseURL string, checker *checks.Checker) *Server {
	raw, err := tmplFS.ReadFile("templates/index.html")
	if err != nil {
		panic(err)
	}
	page := strings.Replace(string(raw), `<link rel="stylesheet" href="/style.css">`, "<style>"+string(styleCSS)+"</style>", 1)
	t := template.Must(template.New("index.html").Parse(page))
	sum := sha256.Sum256(styleCSS)
	return &Server{
		baseURL:     strings.TrimSuffix(baseURL, "/"),
		styleHash:   base64.StdEncoding.EncodeToString(sum[:]),
		checker:     checker,
		cache:       cache.New(time.Hour, 2000),
		tmpl:        t,
		limiter:     newLimiter(30, time.Minute),
		keyLimiter:  newLimiter(300, time.Minute),
		sem:         make(chan struct{}, 16),
		mcpSessions: map[string]time.Time{},
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.landing)
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /v1/version", s.version)
	mux.HandleFunc("GET /v1/domain/{domain}", s.domain)
	mux.HandleFunc("GET /v1/preflight", s.preflight)
	mux.HandleFunc("POST /v1/preflight", s.preflight)
	mux.HandleFunc("POST /v1/bulk", s.bulk)
	mux.HandleFunc("POST /v1/verify", s.verify)
	mux.HandleFunc("GET /llms.txt", s.llms)
	mux.HandleFunc("GET /llms-full.txt", s.llmsFull)
	mux.HandleFunc("GET /openapi.json", s.openapi)
	mux.HandleFunc("GET /robots.txt", s.robots)
	mux.HandleFunc("GET /sitemap.xml", s.sitemap)
	mux.HandleFunc("GET /style.css", s.style)
	mux.HandleFunc("GET /{name}", s.indexNow)
	mux.HandleFunc("POST /mcp", s.mcp)
	mux.HandleFunc("GET /mcp", s.mcp)
	mux.HandleFunc("DELETE /mcp", s.mcp)
	return s.headers(mux)
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
		if strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/mcp" {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
			w.Header().Set("Cache-Control", "no-store")
		} else if r.URL.Path == "/healthz" {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) landing(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'sha256-"+s.styleHash+"'; img-src 'self' data: https://m8ven.ai; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'")
	w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")
	w.Header().Add("Link", fmt.Sprintf("<%s/llms.txt>; rel=\"describedby\"", s.baseURL))

	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	selector := strings.TrimSpace(r.URL.Query().Get("selector"))
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	data := map[string]any{
		"BaseURL": s.baseURL, "Version": Version,
		"Domain": domain, "Selector": selector, "IP": ip,
	}
	if domain != "" {
		if !s.limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		req := model.PreflightRequest{Domain: domain}
		if selector != "" {
			req.Selectors = []string{selector}
		}
		if ip != "" {
			req.SendingIPs = []string{ip}
		}
		report, err := s.run(r.Context(), req)
		if err != nil {
			data["Error"] = err.Error()
		} else {
			data["Report"] = report
		}
	}
	if err := s.tmpl.Execute(w, data); err != nil {
		http.Error(w, "render error", http.StatusInternalServerError)
	}
}

func (s *Server) style(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(styleCSS)
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": Version})
}

func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"name": "preflight", "version": Version})
}

func (s *Server) domain(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	req := model.PreflightRequest{Domain: domain}
	if v := r.URL.Query().Get("selectors"); v != "" {
		req.Selectors = splitList(v)
	}
	if v := r.URL.Query().Get("ips"); v != "" {
		req.SendingIPs = splitList(v)
	}
	if r.URL.Query().Get("tls") == "false" {
		f := false
		req.CheckTLS = &f
	}
	if ok, status, msg := s.allowRequest(r, 1); !ok {
		writeLimitError(w, status, msg)
		return
	}
	report, err := s.run(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) preflight(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req model.PreflightRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, decodeErrorStatus(err), map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if ok, status, msg := s.allowRequest(r, 1); !ok {
		writeLimitError(w, status, msg)
		return
	}
	report, err := s.run(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) run(ctx context.Context, req model.PreflightRequest) (model.Report, error) {
	domain := checks.NormalizeDomain(req.Domain)
	if domain == "" {
		return model.Report{}, fmt.Errorf("invalid domain")
	}
	req.Domain = domain
	if len(req.Selectors) > 10 {
		return model.Report{}, fmt.Errorf("too many selectors")
	}
	if len(req.SendingIPs) > 5 {
		return model.Report{}, fmt.Errorf("too many sending IPs")
	}
	for _, s := range req.Selectors {
		if !validSelector(s) || len(s)+len("._domainkey.")+len(domain) > 253 {
			return model.Report{}, fmt.Errorf("invalid DKIM selector")
		}
	}
	for _, ip := range req.SendingIPs {
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			return model.Report{}, fmt.Errorf("invalid sending IP: %s", ip)
		}
	}

	key := cacheKey(req)
	if v, ok := s.cache.Get(key); ok {
		if rep, ok := v.(model.Report); ok {
			rep.Cached = true
			return rep, nil
		}
	}

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-time.After(5 * time.Second):
		return model.Report{}, fmt.Errorf("server busy, retry shortly")
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	report := s.checker.Run(ctx, req)
	s.cache.Set(key, report)
	return report, nil
}

func cacheKey(req model.PreflightRequest) string {
	ip := "true"
	if req.CheckTLS != nil && !*req.CheckTLS {
		ip = "false"
	}
	return checks.NormalizeDomain(req.Domain) + "|" +
		strings.Join(req.Selectors, ",") + "|" +
		strings.Join(req.SendingIPs, ",") + "|" + ip
}

func validSelector(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
				continue
			}
			return false
		}
	}
	return true
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if host == "127.0.0.1" || host == "::1" {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[0]); ip != "" {
				return ip
			}
		}
	}
	return host
}

type limiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	buckets map[string]*bucket
}

type bucket struct {
	count int
	reset time.Time
}

func newLimiter(n int, w time.Duration) *limiter {
	return &limiter{limit: n, window: w, buckets: map[string]*bucket{}}
}

func (l *limiter) allow(key string) bool {
	return l.allowN(key, 1)
}

func (l *limiter) allowN(key string, n int) bool {
	if n < 1 {
		n = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.buckets[key]
	if b == nil || now.After(b.reset) {
		if n > l.limit {
			return false
		}
		l.buckets[key] = &bucket{count: n, reset: now.Add(l.window)}
		if len(l.buckets) > 10000 {
			for k, v := range l.buckets {
				if now.After(v.reset) {
					delete(l.buckets, k)
				}
			}
		}
		return true
	}
	if b.count+n > l.limit {
		return false
	}
	b.count += n
	return true
}
