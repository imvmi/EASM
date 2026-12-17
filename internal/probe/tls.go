// Package probe implements database-independent, context-aware scan engines.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type TLSTarget struct {
	IP         string `json:"ip"`
	Port       string `json:"port"`
	ServerName string `json:"server_name"`
}

type TLSOptions struct {
	Concurrency int           `json:"concurrency"`
	Rate        int           `json:"rate"`
	Timeout     time.Duration `json:"timeout"`
}

// TLSObservation also records unsuccessful attempts; they are not certificates.
// JSON names intentionally retain the existing raw-evidence schema.
type TLSObservation struct {
	IP              string            `json:"ip"`
	Port            string            `json:"port"`
	ServerName      string            `json:"server_name"`
	Status          string            `json:"status"`
	Error           string            `json:"error,omitempty"`
	FingerprintHash map[string]string `json:"fingerprint_hash,omitempty"`
	SubjectCN       string            `json:"subject_cn,omitempty"`
	SubjectAN       []string          `json:"subject_an,omitempty"`
	IssuerDN        string            `json:"issuer_dn,omitempty"`
	NotBefore       *time.Time        `json:"not_before,omitempty"`
	NotAfter        *time.Time        `json:"not_after,omitempty"`
	Version         string            `json:"tls_version,omitempty"`
	Cipher          string            `json:"cipher,omitempty"`
	ALPN            string            `json:"alpn,omitempty"`
}

// TLSScanner serializes callbacks, returns after all owned work has stopped,
// and propagates cancellation and evidence-write errors to its caller.
type TLSScanner interface {
	Scan(context.Context, []TLSTarget, TLSOptions, func(TLSObservation) error) error
}

type NativeTLS struct{}

func (NativeTLS) Scan(ctx context.Context, targets []TLSTarget, opts TLSOptions, emit func(TLSObservation) error) error {
	if opts.Concurrency < 1 || opts.Rate < 1 || opts.Timeout <= 0 || emit == nil {
		return fmt.Errorf("invalid TLS scan options")
	}
	for _, target := range targets {
		port, err := strconv.Atoi(target.Port)
		if net.ParseIP(target.IP) == nil || err != nil || port < 1 || port > 65535 || target.ServerName == "" {
			return fmt.Errorf("invalid TLS target: %+v", target)
		}
	}
	if len(targets) == 0 {
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan TLSTarget)
	results := make(chan TLSObservation, min(opts.Concurrency, len(targets)))
	var wg sync.WaitGroup
	for i := 0; i < min(opts.Concurrency, len(targets)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				result := scanTLS(ctx, target, opts.Timeout)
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
		for i, target := range targets {
			if i > 0 {
				select {
				case <-ticker.C:
				case <-ctx.Done():
					return
				}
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
		if scanErr != nil {
			continue
		}
		if err := emit(result); err != nil {
			scanErr = err
			cancel()
		}
	}
	return errors.Join(scanErr, ctx.Err())
}

func scanTLS(parent context.Context, target TLSTarget, timeout time.Duration) TLSObservation {
	result := TLSObservation{IP: target.IP, Port: target.Port, ServerName: target.ServerName}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(target.IP, target.Port))
	if err != nil {
		result.Status, result.Error = "connect_error", err.Error()
		if errors.Is(err, syscall.ECONNREFUSED) {
			result.Status = "closed"
		}
		return result
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	client := tls.Client(conn, &tls.Config{
		ServerName: target.ServerName,
		// Discovery records expired/self-signed certificates as evidence.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err = client.HandshakeContext(ctx); err != nil {
		result.Status, result.Error = "handshake_error", err.Error()
		var netErr net.Error
		if ctx.Err() != nil || (errors.As(err, &netErr) && netErr.Timeout()) {
			result.Status = "timeout"
		}
		return result
	}
	state := client.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Status = "no_certificate"
		return result
	}
	cert := state.PeerCertificates[0]
	fingerprint := sha256.Sum256(cert.Raw)
	result.Status = "success"
	result.FingerprintHash = map[string]string{"sha256": hex.EncodeToString(fingerprint[:])}
	result.SubjectCN, result.SubjectAN, result.IssuerDN = cert.Subject.CommonName, cert.DNSNames, cert.Issuer.String()
	result.NotBefore, result.NotAfter = &cert.NotBefore, &cert.NotAfter
	result.Version = map[uint16]string{tls.VersionTLS10: "tls10", tls.VersionTLS11: "tls11", tls.VersionTLS12: "tls12", tls.VersionTLS13: "tls13"}[state.Version]
	result.Cipher, result.ALPN = tls.CipherSuiteName(state.CipherSuite), state.NegotiatedProtocol
	return result
}
