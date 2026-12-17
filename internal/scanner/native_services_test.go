package scanner

import (
	"context"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"easm/internal/core"
)

func TestNativeServicesUsesEmbeddedRulesAndPreservesEvidence(t *testing.T) {
	t.Setenv("PATH", "")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n\x00\xff"))
			conn.Close()
		}
	}()
	defer func() { listener.Close(); wg.Wait() }()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	x := &execution{s: &Scanner{}, j: core.Job{Policy: core.DefaultPolicy()}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := x.nativeServices(ctx, "127.0.0.1", []string{port}, core.EntryAssessment{}); err != nil {
		t.Fatal(err)
	}
	if len(x.result.Records) != 1 || len(x.result.Completed) != 1 {
		t.Fatal(x.result)
	}
	r := x.result.Records[0]
	if r.Data["name"] != "ssh" || r.Data["rule_version"] == "" || r.Source != "native-services" {
		t.Fatal(r)
	}
	banner, err := base64.StdEncoding.DecodeString(text(r.Data["banner_base64"]))
	if err != nil || string(banner) != "SSH-2.0-OpenSSH_9.6\r\n\x00\xff" || strings.Contains(string(core.JSON(r.Data)), `\u0000`) {
		t.Fatal("binary banner or PostgreSQL text projection lost", r.Data, err)
	}
	raw, err := os.ReadFile(filepath.Join(x.r.Dir, x.r.Logs[0].Stdout))
	if err != nil || !strings.Contains(string(raw), "OpenSSH_9.6") {
		t.Fatal("raw banner lost", string(raw), err)
	}
}
