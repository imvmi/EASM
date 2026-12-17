package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

type HTTPTarget struct {
	URL string `json:"url"`
	IP  string `json:"ip"`
}

type HTTPOptions struct {
	Concurrency int           `json:"concurrency"`
	Rate        int           `json:"rate"`
	Timeout     time.Duration `json:"timeout"`
	MaxBody     int64         `json:"max_body"`
}

type HTTPObservation struct {
	URL        string      `json:"url"`
	IP         string      `json:"ip"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	StatusCode int         `json:"status_code,omitempty"`
	Title      string      `json:"title,omitempty"`
	Tech       []string    `json:"tech,omitempty"`
	Webserver  string      `json:"webserver,omitempty"`
	Location   string      `json:"location,omitempty"`
	Headers    http.Header `json:"headers,omitempty"`
	Body       string      `json:"body,omitempty"`
	BodySHA256 string      `json:"body_sha256,omitempty"`
	Truncated  bool        `json:"truncated,omitempty"`
}

type HTTPScanner interface {
	Scan(context.Context, []HTTPTarget, HTTPOptions, func(HTTPObservation) error) error
}

type NativeHTTP struct{}

var webFingerprints = sync.OnceValues(wappalyzer.New)

func (NativeHTTP) Scan(ctx context.Context, targets []HTTPTarget, opts HTTPOptions, emit func(HTTPObservation) error) error {
	if opts.Concurrency < 1 || opts.Rate < 1 || opts.Timeout <= 0 || opts.MaxBody < 1 || opts.MaxBody > 16<<20 || emit == nil {
		return fmt.Errorf("invalid HTTP scan options")
	}
	for _, target := range targets {
		u, err := url.Parse(target.URL)
		if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || net.ParseIP(target.IP) == nil {
			return fmt.Errorf("invalid HTTP target: %+v", target)
		}
	}
	engine, err := webFingerprints()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan HTTPTarget)
	results := make(chan HTTPObservation, min(opts.Concurrency, len(targets)))
	var wg sync.WaitGroup
	for i := 0; i < min(opts.Concurrency, len(targets)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := scanHTTP(ctx, target, opts, engine)
				select {
				case results <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(jobs)
		ticker := time.NewTicker(max(time.Nanosecond, time.Second/time.Duration(opts.Rate)))
		defer ticker.Stop()
		for _, target := range targets {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			select {
			case jobs <- target:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var scanErr error
	for result := range results {
		if scanErr == nil {
			scanErr = emit(result)
			if scanErr != nil {
				cancel()
			}
		}
	}
	return errors.Join(scanErr, ctx.Err())
}

func scanHTTP(parent context.Context, target HTTPTarget, opts HTTPOptions, engine *wappalyzer.Wappalyze) HTTPObservation {
	result := HTTPObservation{URL: target.URL, IP: target.IP}
	u, _ := url.Parse(target.URL)
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()
	transport := &http.Transport{
		// No proxy or resolver can replace the observed backend address. The
		// request URL still supplies the business Host header and independent SNI.
		Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig: &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(target.IP, port))
		},
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", target.URL, nil)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		return result
	}
	req.Header.Set("User-Agent", "EASM/1.0")
	response, err := client.Do(req)
	if err != nil {
		result.Status = "error"
		result.Error = err.Error()
		var timeout net.Error
		var record tls.RecordHeaderError
		switch {
		case ctx.Err() != nil || errors.As(err, &timeout) && timeout.Timeout():
			result.Status = "timeout"
		case errors.Is(err, syscall.ECONNREFUSED):
			result.Status = "closed"
		case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.As(err, &record):
			result.Status = "not_http"
		case strings.Contains(err.Error(), "tls: handshake failure") || strings.Contains(err.Error(), "tls: protocol version not supported") || strings.Contains(err.Error(), "malformed HTTP response"):
			result.Status = "not_http"
		}
		return result
	}
	defer response.Body.Close()
	result.StatusCode = response.StatusCode
	result.Headers = response.Header.Clone()
	result.Webserver = response.Header.Get("Server")
	result.Location = response.Header.Get("Location")
	body, err := io.ReadAll(io.LimitReader(response.Body, opts.MaxBody+1))
	result.Truncated = int64(len(body)) > opts.MaxBody
	if result.Truncated {
		body = body[:opts.MaxBody]
	}
	hash := sha256.Sum256(body)
	result.BodySHA256 = hex.EncodeToString(hash[:])
	result.Body = string(body)
	tech, title := engine.FingerprintWithTitle(response.Header, body)
	result.Title = title
	for name := range tech {
		result.Tech = append(result.Tech, name)
	}
	sort.Strings(result.Tech)
	result.Status = "success"
	if err != nil {
		result.Status = "read_error"
		result.Error = err.Error()
	}
	return result
}
