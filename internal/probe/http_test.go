package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNativeHTTPPinsHostSNIAndRecordsRedirectWithoutFollowing(t *testing.T) {
	t.Setenv("PATH", "")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	var redirected atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer other.Close()
	var mu sync.Mutex
	hosts, snis := []string{}, []string{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		w.Header().Set("Server", "nginx/1.26.0")
		w.Header().Set("Location", other.URL)
		w.WriteHeader(302)
		fmt.Fprint(w, "<html><title>Fixture title</title>"+strings.Repeat("x", 2048)+"</html>")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		snis = append(snis, info.ServerName)
		mu.Unlock()
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	opts := HTTPOptions{Concurrency: 3, Rate: 1000, Timeout: time.Second, MaxBody: 128}
	target := HTTPTarget{URL: "https://business.invalid:" + port + "/health", IP: "127.0.0.1"}
	var got HTTPObservation
	err := (NativeHTTP{}).Scan(context.Background(), []HTTPTarget{target}, opts, func(r HTTPObservation) error { got = r; return nil })
	if err != nil || got.Status != "success" || got.StatusCode != 302 || got.Location != other.URL || !got.Truncated || len(got.Body) != 128 || got.BodySHA256 == "" {
		t.Fatal(got, err)
	}
	if got.Title != "Fixture title" || !strings.Contains(strings.Join(got.Tech, ","), "Nginx") {
		t.Fatal("title/technology missing", got.Title, got.Tech)
	}
	if redirected.Load() != 0 {
		t.Fatal("followed redirect outside pinned target")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hosts) != 1 || hosts[0] != "business.invalid:"+port || len(snis) != 1 || snis[0] != "business.invalid" {
		t.Fatal(hosts, snis)
	}
}

func TestNativeHTTPLimitsConcurrencyAndJoinsAfterCallbackFailure(t *testing.T) {
	var active, peak atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Millisecond):
			fmt.Fprint(w, "ok")
		}
	}))
	defer server.Close()
	targets := make([]HTTPTarget, 40)
	for i := range targets {
		targets[i] = HTTPTarget{URL: server.URL, IP: "127.0.0.1"}
	}
	failure := errors.New("evidence disk full")
	calls := 0
	err := (NativeHTTP{}).Scan(context.Background(), targets, HTTPOptions{Concurrency: 3, Rate: 10000, Timeout: time.Second, MaxBody: 128}, func(HTTPObservation) error { calls++; return failure })
	if !errors.Is(err, failure) || calls != 1 || peak.Load() > 3 {
		t.Fatal(err, calls, peak.Load())
	}
}

func TestNativeHTTPTimeoutAndClosedAreDistinctEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	closed.Close()
	got := map[string]string{}
	err = (NativeHTTP{}).Scan(context.Background(), []HTTPTarget{{URL: server.URL, IP: "127.0.0.1"}, {URL: "http://" + address, IP: "127.0.0.1"}}, HTTPOptions{Concurrency: 2, Rate: 1000, Timeout: 50 * time.Millisecond, MaxBody: 128}, func(r HTTPObservation) error { got[r.URL] = r.Status; return nil })
	if err != nil || got[server.URL] != "timeout" || got["http://"+address] != "closed" {
		t.Fatal(got, err)
	}
}
