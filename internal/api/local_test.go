package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/storage/sqlite"
	"easm/internal/store"
	"easm/internal/worker"
)

// This exercises the production API, Worker, TLS scanner and SQLite Store.
// DNS/port observations are seeded to isolate the recovery and storage contract.
func TestLocalAPIAndWorkerRecoverNativeTLSWithoutPostgres(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("DATABASE_URL", "")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	s, err := store.OpenLocal(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Bootstrap(ctx, "admin", "", ""); err != nil {
		t.Fatal(err)
	}
	handler := (&Server{Store: s, DataDir: dir}).Handler()
	var cookie *http.Cookie
	call := func(method, path string, body any, want int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		request.Header.Set("X-EASM-Request", "1")
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("%s %s: status=%d body=%s", method, path, response.Code, response.Body.String())
		}
		return response
	}
	call("GET", "/healthz", nil, 200)
	call("GET", "/api/projects", nil, 401)
	if w := call("GET", "/api/setup", nil, 200); !strings.Contains(w.Body.String(), `"required":true`) {
		t.Fatal(w.Body.String())
	}
	credentials := map[string]string{"username": "admin", "password": "local-api-password"}
	call("POST", "/api/setup", credentials, 201)
	w := call("POST", "/api/login", credentials, 200)
	cookie = w.Result().Cookies()[0]
	call("GET", "/api/dictionaries", nil, 200)
	call("GET", "/api/inventory?view=summary", nil, http.StatusOK)
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	p.AllowPrivate = true
	w = call("POST", "/api/projects", projectInput{Name: "offline-storage", Policy: p}, 201)
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	project := created.ID
	call("POST", fmt.Sprintf("/api/projects/%d/roots", project), map[string]any{"domains": []string{"example.com"}}, 200)
	call("GET", fmt.Sprintf("/api/projects/%d/roots", project), nil, 200)
	call("PUT", fmt.Sprintf("/api/projects/%d", project), projectInput{Name: "offline-storage", Policy: p}, 200)
	domains := []string{"api.example.com"}
	w = call("POST", fmt.Sprintf("/api/projects/%d/known-domains/preview", project), map[string]any{"domains": domains}, 200)
	var preview store.KnownDomainPreview
	if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	w = call("POST", fmt.Sprintf("/api/projects/%d/known-domains", project), map[string]any{"domains": domains, "token": preview.Token, "note": "API fixture"}, 200)
	var imported struct {
		IDs []int64 `json:"ids"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imported); err != nil || len(imported.IDs) != 1 {
		t.Fatal(w.Body.String(), err)
	}
	call("PUT", fmt.Sprintf("/api/projects/%d/known-domains/%d", project, imported.IDs[0]), map[string]any{"enabled": false, "note": "disabled before scan"}, 200)
	w = call("GET", fmt.Sprintf("/api/projects/%d/known-domains", project), nil, 200)
	if !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatal(w.Body.String())
	}
	call("PUT", "/api/source-config", core.SourceConfig{}, 200)
	call("PUT", "/api/cdn-config", core.DefaultCloudConfig(), 200)
	call("POST", "/api/users", userInput{Username: "member", Password: "member-api-password", Role: "member"}, 201)
	var member int64
	if err := s.ReadRow(ctx, "SELECT id FROM users WHERE username=$1", "member").Scan(&member); err != nil {
		t.Fatal(err)
	}
	call("PUT", fmt.Sprintf("/api/users/%d", member), userInput{Role: "member", Password: "changed-api-password"}, 200)
	w = call("POST", fmt.Sprintf("/api/projects/%d/scans", project), nil, 201)
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	scan := created.ID
	call("GET", "/api/scans", nil, 200)
	// A real local TLS listener records the SNI sent while dialing the IP.
	sni := make(chan string, 8)
	ip := ""
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		prefix, e := netip.ParsePrefix(address.String())
		if e == nil && prefix.Addr().Is4() && prefix.Addr().IsGlobalUnicast() {
			ip = prefix.Addr().String()
			break
		}
	}
	if ip == "" {
		t.Skip("scanner policy requires a non-loopback unicast interface")
	}
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	peer.Listener.Close()
	peer.Listener, err = net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	peer.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) { sni <- hello.ServerName; return nil, nil }}
	peer.StartTLS()
	defer peer.Close()
	_, port, err := net.SplitHostPort(peer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var interrupted *core.Job
	for {
		j, err := s.Claim(ctx, "fixture-prerequisites")
		if err != nil || j == nil {
			t.Fatal(j, err)
		}
		if j.Stage == "tls-feedback" {
			interrupted = j
			break
		}
		r := core.Result{}
		switch j.Stage {
		case "passive":
			r.Records = []core.Record{{Kind: "domain", Key: "example.com", Source: "fixture", Data: map[string]any{"name": "example.com"}}}
		case "dns":
			r.Records = []core.Record{{Kind: "dns", Key: "example.com", Source: "fixture", Data: map[string]any{"a": []string{ip}}}}
		case "ports":
			r.Records = []core.Record{{Kind: "endpoint", Key: net.JoinHostPort(ip, port), Source: "fixture", Data: map[string]any{"ip": ip, "port": port}}}
		case "tls":
			// First-round fixture negatives prevent the feedback probe from
			// touching unrelated services on this machine's default ports.
			for _, p := range []string{"80", "443"} {
				r.Completed = append(r.Completed, core.Probe{Kind: "tls", Key: string(core.JSON([]string{"example.com", ip, p}))})
			}
		}
		if err := s.Finish(ctx, *j, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE jobs SET status='succeeded',finished_at=? WHERE scan_id=? AND id<>?", sqlite.Timestamp(time.Now()), scan, interrupted.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.OpenLocal(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	handler = (&Server{Store: s, DataDir: dir}).Handler()
	call("GET", "/api/me", nil, 200) // Sessions survive the restart.
	if err := s.Finish(ctx, *interrupted, core.Result{}, nil); err == nil {
		t.Fatal("interrupted generation was accepted")
	}
	wctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	wk := &worker.Worker{Store: s, Scanner: &scanner.Scanner{Store: s, DataDir: dir}, Concurrency: 1}
	go func() { done <- wk.Run(wctx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for finished := false; !finished; {
		select {
		case <-ctx.Done():
			t.Fatal("TLS worker did not complete", ctx.Err())
		case <-tick.C:
			var status, runError string
			var generation int64
			if err := s.ReadRow(ctx, "SELECT status,error,generation FROM jobs WHERE id=$1", interrupted.ID).Scan(&status, &runError, &generation); err != nil {
				t.Fatal(err)
			}
			if status == "failed" || status == "pending" {
				t.Fatal("native TLS failed", status, runError)
			}
			if status == "succeeded" {
				if generation != interrupted.Generation+1 {
					t.Fatal("generation not advanced", generation)
				}
				finished = true
			}
		}
	}
	select {
	case host := <-sni:
		if host != "example.com" {
			t.Fatal("lost business SNI", host)
		}
	default:
		t.Fatal("no TLS connection")
	}
	if err := s.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	w = call("GET", "/api/assets?kind=tls", nil, 200)
	var assets []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &assets); err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0]["key"] != net.JoinHostPort("example.com", port)+"@"+ip {
		t.Fatal("missing TLS binding", w.Body.String())
	}
	call("GET", "/api/summary", nil, 200)
	call("GET", "/api/events?timezone=UTC&date="+time.Now().UTC().Format("2006-01-02"), nil, 200)
	call("GET", "/api/execution-resources", nil, 200)
	w = call("GET", fmt.Sprintf("/api/scans/%d", scan), nil, 200)
	if !strings.Contains(w.Body.String(), `"native-tls"`) || !strings.Contains(w.Body.String(), `"status":"succeeded"`) {
		t.Fatal("missing execution evidence", w.Body.String())
	}
	call("POST", "/api/setup", credentials, 409)
	call("POST", "/api/logout", nil, 200)
	call("GET", "/api/me", nil, 401)
}
