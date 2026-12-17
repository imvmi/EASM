package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easm/internal/core"
)

func TestWebProtocolMismatchStaysInRawEvidenceOnly(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
case "$1" in -version) echo fixture; exit 0;; esac
echo '{"url":"http://app.example.com:443/","host":"8.8.8.8","status_code":400,"title":"400 The plain HTTP request was sent to HTTPS port"}'
echo '{"url":"http://8.8.8.8:443/","host":"8.8.8.8","status_code":400,"title":"400 The plain HTTP request was sent to HTTPS port"}'
echo '{"url":"https://app.example.com/","host":"8.8.8.8","status_code":200,"title":"Business app"}'
echo '{"url":"http://app.example.com:8443/","host":"8.8.8.8","status_code":400,"title":"Application validation error"}'
`
	if err := os.WriteFile(filepath.Join(bin, "httpx"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	x := &execution{s: &Scanner{ExternalTools: true}, j: core.Job{Root: "example.com", Policy: core.DefaultPolicy()}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "app.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}}}}}}
	if err := x.webOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.result.Records) != 2 || len(x.result.Edges) != 4 || len(x.result.Completed) == 0 {
		t.Fatal(x.result)
	}
	for _, r := range x.result.Records {
		if strings.HasPrefix(r.Key, "http://") && !strings.Contains(r.Key, ":8443") {
			t.Fatal("protocol rejection became asset", r)
		}
	}
	if len(x.r.Logs) != 1 {
		t.Fatal(x.r.Logs)
	}
	raw, err := os.ReadFile(filepath.Join(x.r.Dir, x.r.Logs[0].Stdout))
	if err != nil || !strings.Contains(string(raw), "The plain HTTP request was sent to HTTPS port") {
		t.Fatal("raw evidence lost", err)
	}
}
