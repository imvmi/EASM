package scanner_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/store"
	"easm/internal/worker"
	"golang.org/x/net/dns/dnsmessage"
)

// Runs in an isolated Linux test environment: the only open service is this test's
// fixture. No stage outputs/checkpoints are seeded and no engine is mocked.
// Passive providers are explicitly excluded, keeping acceptance independent of
// third-party uptime while executing the actual native passive adapter.
func TestNativeStandaloneScanAcceptance(t *testing.T) {
	if os.Getenv("EASM_NATIVE_ACCEPTANCE") != "1" {
		t.Skip("run in an isolated Linux test environment with EASM_NATIVE_ACCEPTANCE=1")
	}
	t.Setenv("PATH", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("EASM_CHROME_PATH", "/missing/optional-chrome")
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	ip := ""
	for _, address := range addresses {
		if n, ok := address.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip = n.IP.String()
			break
		}
	}
	if ip == "" {
		t.Fatal("acceptance needs an isolated non-loopback interface")
	}
	var mu sync.Mutex
	hosts := map[string]bool{}
	web := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts[r.Host] = true
		mu.Unlock()
		w.Header().Set("Server", "nginx/1.26.0")
		fmt.Fprint(w, "<html><title>Native acceptance</title></html>")
	}))
	web.Listener.Close()
	web.Listener, err = net.Listen("tcp", net.JoinHostPort(ip, "8443"))
	if err != nil {
		t.Fatal(err)
	}
	web.StartTLS()
	defer web.Close()
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, peer, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			q.Response = true
			q.RecursionAvailable = true
			for _, question := range q.Questions {
				host := strings.TrimSuffix(question.Name.String(), ".")
				if host != "example.test" && host != "www.example.test" {
					q.RCode = dnsmessage.RCodeNameError
					continue
				}
				if question.Type == dnsmessage.TypeA {
					var a [4]byte
					copy(a[:], net.ParseIP(ip).To4())
					q.Answers = append(q.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: a}})
				}
			}
			raw, _ := q.Pack()
			dns.WriteTo(raw, peer)
		}
	}()
	defer func() { dns.Close(); wg.Wait() }()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	data := t.TempDir()
	s, err := store.OpenLocal(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Bootstrap(ctx, "admin", "native-acceptance-password", ""); err != nil {
		t.Fatal(err)
	}
	dictionary, err := s.AddDictionary(ctx, "native acceptance", []byte("www\n"), "fixture")
	if err != nil {
		t.Fatal(err)
	}
	cfg := core.SourceConfig{Sources: []string{"crtsh"}, Excluded: []string{"crtsh"}, Resolvers: []string{dns.LocalAddr().String()}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES('sources',?)", string(core.JSON(cfg)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	p.DictionaryID = dictionary
	p.AllowPrivate = true
	p.PortScanMode = "connect"
	p.Retries = 0
	p.Screenshots = true
	p.Rate = 1000
	p.PortRate = 5000
	if os.Getenv("EASM_NATIVE_ACCEPTANCE_ALL") == "1" {
		p.Ports, p.PortScanMode = "all", "auto"
	}
	project, err := s.CreateProject(ctx, "native acceptance", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRoots(ctx, project, []string{"example.test"}); err != nil {
		t.Fatal(err)
	}
	scan, err := s.StartScan(ctx, project, "native-acceptance")
	if err != nil {
		t.Fatal(err)
	}
	workCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	w := worker.Worker{Store: s, Scanner: &scanner.Scanner{Store: s, DataDir: data}, Concurrency: 3}
	go func() { done <- w.Run(workCtx) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		var pending int
		if err := s.ReadRow(ctx, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status NOT IN ('succeeded','failed','cancelled')", scan).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending == 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("scan did not finish", ctx.Err())
		case <-ticker.C:
		}
	}
	rows, err := s.Query(ctx, "SELECT stage,status,error,result FROM jobs WHERE scan_id=$1 ORDER BY id", scan)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 14 {
		t.Fatal("DAG incomplete", len(rows))
	}
	engines := map[string]bool{}
	fallback := false
	for _, row := range rows {
		if row["status"] != "succeeded" {
			t.Fatalf("stage failed: %+v", row)
		}
		raw := core.JSON(row["result"])
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		// Result metadata is stored directly in jobs.result.
		if logs, ok := result["commands"].([]any); ok {
			for _, v := range logs {
				log := v.(map[string]any)
				if log["engine"] != "go" {
					t.Fatal("external executable used", log)
				}
				engines[fmt.Sprint(log["tool"])] = true
				if log["scan_mode"] == "connect" && fmt.Sprint(log["fallback_reason"]) != "" && log["fallback_reason"] != nil {
					fallback = true
				}
			}
		}
	}
	for _, engine := range []string{"native-passive", "native-dns", "native-ports", "native-services", "native-http", "native-tls"} {
		if !engines[engine] {
			t.Fatal("native engine not exercised", engine, engines)
		}
	}
	if os.Getenv("EASM_NATIVE_ACCEPTANCE_ALL") == "1" && !fallback {
		t.Fatal("unprivileged auto mode did not retain Connect fallback evidence")
	}
	for _, kind := range []string{"domain", "dns", "ip", "endpoint", "service", "web", "certificate", "tls"} {
		var count int
		if err := s.ReadRow(ctx, "SELECT count(*) FROM assets WHERE project_id=$1 AND kind=$2", project, kind).Scan(&count); err != nil || count == 0 {
			t.Fatal("asset missing", kind, count, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !hosts["www.example.test:8443"] || !hosts["example.test:8443"] {
		t.Fatal("business Host lost", hosts)
	}
}
