package scanner

import (
	"bytes"
	"context"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easm/internal/core"
)

func TestScreenshotDialPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, address := range []string{"capture.example.test:80", "127.0.0.1:80"} {
		if c, e := screenshotDial(ctx, "capture.example.test", "127.0.0.1", core.DefaultPolicy(), address); e == nil {
			c.Close()
			t.Fatal("loopback permitted")
		}
	}
}

// Opt-in real Chromium test. The fixture is served on a private interface,
// since loopback is intentionally excluded by the scanner's existing policy.
func TestRealBackendScreenshots(t *testing.T) {
	if os.Getenv("EASM_TEST_SCREENSHOTS") != "1" {
		t.Skip("set EASM_TEST_SCREENSHOTS=1 with Chromium installed")
	}
	policy := core.DefaultPolicy()
	policy.AllowPrivate = true
	policy.Screenshots = true
	dataDir := t.TempDir()
	if dir := os.Getenv("EASM_TEST_SCREENSHOT_OUTPUT"); dir != "" {
		dataDir = dir
	}
	runDir := filepath.Join(dataDir, "runs", "999999", "999999", "1")
	if e := os.MkdirAll(runDir, 0700); e != nil {
		t.Fatal(e)
	}
	addresses, e := net.InterfaceAddrs()
	if e != nil {
		t.Fatal(e)
	}
	ip := ""
	for _, address := range addresses {
		if n, ok := address.(*net.IPNet); ok && n.IP.To4() != nil && core.AllowedIP(n.IP.String(), policy) {
			ip = n.IP.String()
			break
		}
	}
	if ip == "" {
		t.Fatal("no private interface for screenshot fixture")
	}
	for _, secure := range []bool{false, true} {
		var gotHost, gotSNI string
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				gotHost = r.Host
				if r.TLS != nil {
					gotSNI = r.TLS.ServerName
				}
				http.Redirect(w, r, "/rendered", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><body style="margin:0;background:rgb(15,90,180);color:white"><h1>Backend capture fixture</h1></body></html>`))
		}))
		srv.Listener.Close()
		srv.Listener, e = net.Listen("tcp", "0.0.0.0:0")
		if e != nil {
			t.Fatal(e)
		}
		scheme := "http"
		if secure {
			scheme = "https"
			srv.StartTLS()
		} else {
			srv.Start()
		}
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		target := scheme + "://capture.example.test:" + port
		x := &execution{s: &Scanner{DataDir: dataDir}, j: core.Job{Policy: policy}, r: &Runner{Dir: runDir}}
		shots := x.screenshots(context.Background(), target, []map[string]any{{"ip": ip}})
		srv.Close()
		if len(shots) != 1 || shots[0]["error"] != nil {
			t.Fatal(shots)
		}
		finalURL := shots[0]["final_url"].(string)
		image, e := os.ReadFile(filepath.Join(dataDir, shots[0]["path"].(string)))
		if e != nil {
			t.Fatal(e)
		}
		if dir := os.Getenv("EASM_TEST_SCREENSHOT_OUTPUT"); dir != "" {
			if e := os.WriteFile(filepath.Join(dir, scheme+"-fixture.json"), core.JSON(shots), 0600); e != nil {
				t.Fatal(e)
			}
		}
		if gotHost != "capture.example.test:"+port || strings.TrimSuffix(finalURL, "/") != target+"/rendered" || secure && gotSNI != "capture.example.test" {
			t.Fatal("Host or navigation changed", gotHost, finalURL)
		}
		decoded, e := png.Decode(bytes.NewReader(image))
		if e != nil {
			t.Fatal(e)
		}
		if decoded.Bounds().Dx() != 1440 || decoded.Bounds().Dy() != 900 {
			t.Fatal("wrong viewport", decoded.Bounds())
		}
		r, g, b, _ := decoded.At(700, 500).RGBA()
		if r>>8 != 15 || g>>8 != 90 || b>>8 != 180 {
			t.Fatal("captured an error page instead of pinned backend", r, g, b)
		}
		failed := x.screenshots(context.Background(), target, []map[string]any{{"ip": ip}})
		if len(failed) != 1 || failed[0]["error"] == nil || failed[0]["path"] != nil {
			t.Fatal("closed backend was captured as a successful page", failed)
		}
	}
}
