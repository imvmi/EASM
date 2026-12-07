package scanner

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"easm/internal/core"
)

type riskHTTP struct {
	URL               string            `json:"url"`
	IP                string            `json:"ip"`
	Host              string            `json:"host"`
	At                time.Time         `json:"at"`
	Status            int               `json:"status"`
	Error             string            `json:"error,omitempty"`
	Server            string            `json:"server,omitempty"`
	Body              string            `json:"body_excerpt,omitempty"`
	BodyHash          string            `json:"body_sha256,omitempty"`
	Truncated         bool              `json:"truncated"`
	TLSVersion        uint16            `json:"tls_version,omitempty"`
	CertificateSHA256 string            `json:"certificate_sha256,omitempty"`
	Rule              *core.BindingRule `json:"rule,omitempty"`
}

// Pin the connection to a policy-filtered address; URL host is retained for
// HTTP Host and TLS SNI. Redirects are evidence, never new scan targets.
func probeRiskHTTP(ctx context.Context, host, ip, scheme string, names []string, policy core.Policy) riskHTTP {
	if !core.AllowedIP(ip, policy) {
		return riskHTTP{URL: scheme + "://" + host + "/", IP: ip, Host: host, At: time.Now().UTC(), Error: "address excluded by project policy"}
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	return probeRiskHTTPPort(ctx, host, ip, scheme, port, names)
}

func probeRiskHTTPPort(ctx context.Context, host, ip, scheme string, port int, names []string) riskHTTP {
	r := riskHTTP{URL: scheme + "://" + host + "/", IP: ip, Host: host, At: time.Now().UTC()}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	req.Header.Set("User-Agent", "EASM-DNS-Entry-Check/1.0")
	resp, err := client.Do(req)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer resp.Body.Close()
	r.Status = resp.StatusCode
	r.Server = resp.Header.Get("Server")
	if resp.TLS != nil {
		r.TLSVersion = resp.TLS.Version
		if len(resp.TLS.PeerCertificates) > 0 {
			r.CertificateSHA256 = core.Hash(resp.TLS.PeerCertificates[0].Raw)
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Truncated = len(body) > 65536
	if r.Truncated {
		body = body[:65536]
	}
	r.BodyHash = core.Hash(body)
	r.Rule = core.MatchBinding(names, r.Status, string(body))
	// Keep the matched marker, rather than arbitrary business content, inline.
	if r.Rule != nil {
		r.Body = r.Rule.Marker
	}
	return r
}
