package checks

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

var blockedIPNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, cidr := range []string{"100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4"} {
		_, n, err := net.ParseCIDR(cidr)
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// isPublicIP reports whether an address is safe to dial from the checker.
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range blockedIPNets {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// publicHostIPs resolves host with the checker resolver and keeps only public
// addresses. The returned IPs are dialed directly, so a second lookup cannot
// rebind the name to a private address.
func (c *Checker) publicHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := c.Resolver.LookupHost(ctx, host)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, a := range addrs {
		ip := net.ParseIP(strings.TrimSpace(a))
		if ip != nil && isPublicIP(ip) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no public IP address", host)
	}
	return out, nil
}

func dialPublic(ctx context.Context, ips []net.IP, port string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable public address")
	}
	return nil, lastErr
}

// stsHTTPClient fetches MTA-STS policies without following redirects and only
// connects to public IPv4/IPv6 addresses on port 443.
func (c *Checker) stsHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if port != "443" {
				return nil, fmt.Errorf("port %s not allowed", port)
			}
			ips, err := c.publicHostIPs(ctx, host)
			if err != nil {
				return nil, err
			}
			return dialPublic(ctx, ips, "443")
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: 5 * time.Second,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
