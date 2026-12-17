package scanner

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"easm/internal/core"
	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/chromedp"
)

// All browser HTTP(S) traffic goes through this proxy. The original hostname
// always dials the observed backend IP (preserving Host and SNI), including
// redirects back to it. Other resources are resolved and policy-checked at dial
// time, so Chromium cannot silently pick a different CDN backend.
func screenshotDial(ctx context.Context, host, ip string, policy core.Policy, address string) (net.Conn, error) {
	h, p, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	addresses := []string{ip}
	if !strings.EqualFold(strings.TrimSuffix(h, "."), host) {
		addresses, e = net.DefaultResolver.LookupHost(ctx, h)
		if e != nil {
			return nil, e
		}
	}
	var last error
	for _, a := range addresses {
		if !core.AllowedIP(a, policy) {
			last = fmt.Errorf("screenshot address excluded by policy: %s", a)
			continue
		}
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(a, p))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("no screenshot address")
	}
	return nil, last
}

func screenshotProxy(ctx context.Context, host, ip string, policy core.Policy) (string, func(), error) {
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		return "", nil, e
	}
	transport := &http.Transport{DialContext: func(c context.Context, network, address string) (net.Conn, error) {
		return screenshotDial(c, host, ip, policy, address)
	}, ResponseHeaderTimeout: 10 * time.Second, DisableKeepAlives: true}
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			up, e := screenshotDial(ctx, host, ip, policy, r.Host)
			if e != nil {
				http.Error(w, e.Error(), 502)
				return
			}
			defer up.Close()
			client, rw, e := w.(http.Hijacker).Hijack()
			if e != nil {
				return
			}
			defer client.Close()
			deadline := time.Now().Add(35 * time.Second)
			up.SetDeadline(deadline)
			client.SetDeadline(deadline)
			stop := context.AfterFunc(ctx, func() { up.Close(); client.Close() })
			defer stop()
			rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			if e = rw.Flush(); e != nil {
				return
			}
			done := make(chan struct{})
			go func() { io.Copy(up, rw); up.Close(); close(done) }()
			io.Copy(client, up)
			client.Close()
			<-done
			return
		}
		if r.URL.Scheme != "http" {
			http.Error(w, "HTTP proxy request required", 400)
			return
		}
		out := r.Clone(ctx)
		out.RequestURI = ""
		out.Header.Del("Proxy-Connection")
		out.Header.Del("Proxy-Authorization")
		resp, e := transport.RoundTrip(out)
		if e != nil {
			// A synthetic 502 HTML page would otherwise be captured as a
			// successful website screenshot. Fail the browser request instead.
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	})}
	go server.Serve(l)
	return "http://" + l.Addr().String(), func() { server.Close(); transport.CloseIdleConnections() }, nil
}

func captureScreenshot(ctx context.Context, target, ip string, policy core.Policy) ([]byte, string, error) {
	u, e := url.Parse(target)
	if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || !core.AllowedIP(ip, policy) {
		return nil, "", fmt.Errorf("invalid screenshot target")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	proxy, closeProxy, e := screenshotProxy(ctx, u.Hostname(), ip, policy)
	if e != nil {
		return nil, "", e
	}
	defer closeProxy()
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	opts = append(opts, chromedp.ProxyServer(proxy), chromedp.Flag("proxy-bypass-list", "<-loopback>"), chromedp.Flag("disable-quic", true), chromedp.Flag("force-webrtc-ip-handling-policy", "disable_non_proxied_udp"), chromedp.Flag("ignore-certificate-errors", true), chromedp.WindowSize(1440, 900))
	if executable := core.ChromeExecutable(); executable != "" {
		opts = append(opts, chromedp.ExecPath(executable))
	}
	if os.Getenv("EASM_CHROME_NO_SANDBOX") == "true" {
		opts = append(opts, chromedp.NoSandbox)
	}
	alloc, stop := chromedp.NewExecAllocator(ctx, opts...)
	defer stop()
	page, closePage := chromedp.NewContext(alloc)
	defer closePage()
	var image []byte
	var finalURL string
	e = chromedp.Do(page, chromedp.EmulateViewport(1440, 900))
	if e == nil {
		_, e = chromedp.CallBrowser(page, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{Behavior: browser.SetDownloadBehaviorBehaviorDeny})
	}
	if e == nil {
		e = chromedp.Do(page, chromedp.Navigate(target), chromedp.WaitReady(chromedp.CSS("body")))
	}
	if e == nil {
		finalURL, e = chromedp.Run(page, chromedp.Location())
	}
	if e == nil {
		image, e = chromedp.Run(page, chromedp.CaptureScreenshot())
	}
	if e == nil && (len(image) == 0 || len(image) > 8<<20) {
		e = fmt.Errorf("screenshot size out of bounds")
	}
	return image, finalURL, e
}

func (x *execution) screenshots(ctx context.Context, target string, backends []map[string]any) []map[string]any {
	if !x.j.Policy.Screenshots {
		return nil
	}
	shots := []map[string]any{}
	if core.ChromeExecutable() == "" {
		x.result.Meta["screenshot_capability"] = "unavailable"
		for _, b := range backends {
			shots = append(shots, map[string]any{"url": target, "ip": text(b["ip"]), "status": "unavailable", "error": "optional Chrome/Chromium executable not found"})
		}
		return shots
	}
	for _, b := range backends {
		ip := text(b["ip"])
		shot := map[string]any{"url": target, "ip": ip, "captured_at": time.Now().UTC().Format(time.RFC3339Nano)}
		slots := x.s.slots("screenshots")
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			shot["error"] = ctx.Err().Error()
			shots = append(shots, shot)
			continue
		}
		image, finalURL, e := captureScreenshot(ctx, target, ip, x.j.Policy)
		<-slots
		shot["captured_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		if e == nil {
			name := "screenshot-" + core.Hash(image) + ".png"
			path := filepath.Join(x.r.Dir, name)
			e = os.WriteFile(path, image, 0600)
			if e == nil {
				var rel string
				rel, e = filepath.Rel(x.s.DataDir, path)
				if e == nil {
					shot["path"] = filepath.ToSlash(rel)
					shot["id"] = core.Hash([]byte(rel))
					shot["final_url"] = finalURL
				}
			}
		}
		if e != nil {
			shot["error"] = e.Error()
		}
		shots = append(shots, shot)
	}
	return shots
}
