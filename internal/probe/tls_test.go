package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestNativeTLSBindsIPAndSNIWithoutTools(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var mu sync.Mutex
	snis := map[string]bool{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		snis[hello.ServerName] = true
		mu.Unlock()
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	ip, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	targets := []TLSTarget{{IP: ip, Port: port, ServerName: "first.example.invalid"}, {IP: ip, Port: port, ServerName: "second.example.invalid"}}
	var results []TLSObservation
	err := (NativeTLS{}).Scan(context.Background(), targets, TLSOptions{Concurrency: 2, Rate: 1000, Timeout: time.Second}, func(result TLSObservation) error {
		results = append(results, result)
		return nil
	})
	if err != nil || len(results) != 2 {
		t.Fatalf("results=%+v error=%v", results, err)
	}
	hash := sha256.Sum256(server.Certificate().Raw)
	for _, result := range results {
		if result.Status != "success" || result.IP != ip || result.Port != port || result.FingerprintHash["sha256"] != hex.EncodeToString(hash[:]) || result.NotAfter == nil || result.Version == "" || result.Cipher == "" || result.IssuerDN == "" {
			t.Fatalf("incomplete or misbound certificate: %+v", result)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !snis[targets[0].ServerName] || !snis[targets[1].ServerName] {
		t.Fatal("business SNI lost", snis)
	}
}

func TestNativeTLSCancellationClosesStalledHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted, closed := make(chan struct{}), make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	ip, port, _ := net.SplitHostPort(listener.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (NativeTLS{}).Scan(ctx, []TLSTarget{{ip, port, "stalled.invalid"}}, TLSOptions{1, 1, time.Minute}, func(TLSObservation) error { return nil })
	}()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("connection not started")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost", err)
		}
	case <-time.After(time.Second):
		t.Fatal("scan did not stop")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("connection remained open after cancellation")
	}
}

func TestNativeTLSEvidenceFailurePropagates(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	ip, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	want := errors.New("evidence disk full")
	err := (NativeTLS{}).Scan(context.Background(), []TLSTarget{{ip, port, "fixture.invalid"}}, TLSOptions{1, 100, time.Second}, func(TLSObservation) error { return want })
	if !errors.Is(err, want) {
		t.Fatal("write failure lost", err)
	}
}
