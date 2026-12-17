package scanner

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/probe"
	"easm/internal/testutil"
)

func TestCloudEntryToolsHostPathsAndEvidence(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"naabu": `#!/bin/sh
case "$1" in -version) echo fixture; exit 0;; esac
echo '{"ip":"8.8.8.8","port":8443,"cdn":false}'
`,
		"httpx": `#!/bin/sh
case "$1" in -version) echo fixture; exit 0;; esac
echo '{"url":"https://api.example.com/","host":"8.8.8.8","status_code":404}'
echo '{"url":"https://api.example.com/health","host":"8.8.8.8","status_code":401}'
`,
		"tlsx": `#!/bin/sh
case "$1" in -version) echo fixture; exit 0;; esac
echo '{"ip":"8.8.8.8","port":8443,"fingerprint_hash":{"sha256":"fixture"},"subject_cn":"api.example.com"}'
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	c := core.DefaultCloudConfig()
	for i := range c.EntryRules {
		if c.EntryRules[i].Type == "api_gateway" {
			c.EntryRules[i].WebPorts = []int{8443}
			c.EntryRules[i].WebPaths = []string{"/health"}
		}
	}
	makeExecution := func(cname string) *execution {
		p := core.DefaultPolicy()
		p.Ports = "all"
		p.PortScanMode = "connect"
		return &execution{s: &Scanner{ExternalTools: true, TLSProbe: testutil.RecordedTLS{}}, j: core.Job{Root: "example.com", Policy: p, CDNConfig: c}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "api.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}, "cname": []string{cname}}}}}}
	}
	ctx := context.Background()
	// Naabu's CDN limiter is part of both cache and feedback identity: the
	// same IP classified as ALB must not reuse an earlier 80/443-only probe.
	limited := makeExecution("unknown.example.net")
	alb := makeExecution("alb-1.cn-shanghai.volcenginealb.com")
	limitedTargets, _ := limited.targets(ctx)
	albTargets, _ := alb.targets(ctx)
	if !naabuCDNLimit(c, limitedTargets, "8.8.8.8") || naabuCDNLimit(c, albTargets, "8.8.8.8") || limited.portCompletionKey("8.8.8.8", limitedTargets) == alb.portCompletionKey("8.8.8.8", albTargets) {
		t.Fatal("ALB listener discovery can reuse a CDN-restricted completion")
	}
	for _, cname := range []string{"alb-1.cn-shanghai.volcenginealb.com", "alb-1.cn-shanghai.alb.aliyuncsslb.com"} {
		x := makeExecution(cname)
		if err := x.portsOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 1 || slices.Contains(x.r.Logs[0].Args, "-ec") || len(x.result.Records) != 1 {
			t.Fatal("ALB listener discovery limited", x.r.Logs)
		}
		if x.result.Records[0].Data["shared_infrastructure"] == true {
			t.Fatal("ALB falsely marked shared")
		}
		x.inputSnapshot["endpoint"] = x.result.Records
		x.r.Logs = nil
		if err := x.services(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) > 0 {
			t.Fatal("ALB reached generic Nmap")
		}
		ports, _, err := x.endpointTargets(ctx)
		if err != nil || !slices.Contains(ports["8.8.8.8"], "8443") {
			t.Fatal("nonstandard listener lost", ports, err)
		}
	}
	for _, cname := range []string{"api.example.com.volcgslb.com", "sx-img-ipv4.volcgtm.com.", "id.apigateway-cn-shanghai.volceapi.com", "API.EXAMPLE.COM.C.VEDCDNLB.COM.", "MAIL.MXHICHINA.COM.", "QIYE.ALIYUN.COM."} {
		x := makeExecution(cname)
		if err := x.ports(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 0 || len(x.result.Meta["cloud_entry_decisions"].([]map[string]any)) != 1 {
			t.Fatal("skip policy/evidence missing", x.result)
		}
		x.inputSnapshot["endpoint"] = []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Data: map[string]any{"ip": "8.8.8.8", "port": 443}}}
		if err := x.services(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 0 {
			t.Fatal("shared entry reached Nmap", cname, x.r.Logs)
		}
		if err := x.web(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 1 {
			t.Fatal("shared entry probed naked IP", cname, x.r.Logs)
		}
		args := x.r.Logs[0].Args
		input, err := os.ReadFile(args[slices.Index(args, "-l")+1])
		if err != nil || string(input) != "api.example.com\n" {
			t.Fatal("business Host lost", cname, string(input), err)
		}
		x.r.Logs = nil
		if err := x.tls(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 1 || x.r.Logs[0].Parameters["targets"].([]probe.TLSTarget)[0].ServerName != "api.example.com" {
			t.Fatal("business SNI lost", cname, x.r.Logs)
		}
	}
	x := makeExecution("id.apigateway-cn-shanghai.volceapi.com")
	if err := x.web(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) != 1 {
		t.Fatal("cloud entry also probed naked IP", x.r.Logs)
	}
	args := x.r.Logs[0].Args
	for _, flag := range []string{"-l", "-path", "-ports"} {
		if !slices.Contains(args, flag) {
			t.Fatal("missing tool flag", flag, args)
		}
	}
	input, err := os.ReadFile(args[slices.Index(args, "-l")+1])
	if err != nil {
		t.Fatal(err)
	}
	if string(input) != "api.example.com\n" || args[slices.Index(args, "-path")+1] != "/,/health" || !strings.Contains(args[slices.Index(args, "-ports")+1], "https:8443") {
		t.Fatal("Host/paths/ports not preserved", string(input), args)
	}
	if len(x.result.Records) != 2 || x.result.Records[0].Key == x.result.Records[1].Key {
		t.Fatal("API paths merged or 401/404 discarded", x.result.Records)
	}
	for _, r := range x.result.Records {
		backends := r.Data["backends"].([]map[string]any)
		if len(backends) != 1 || backends[0]["cloud_entry"] == nil {
			t.Fatal("response classification lost", r)
		}
	}
	x = makeExecution("id.apigateway-cn-shanghai.volceapi.com")
	if err := x.tls(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) != 1 || x.r.Logs[0].Parameters["targets"].([]probe.TLSTarget)[0].ServerName != "api.example.com" {
		t.Fatal("TLS SNI lost", x.r.Logs)
	}
	found := false
	for _, r := range x.result.Records {
		if r.Kind == "tls" {
			found = r.Data["cloud_entry"] != nil
		}
	}
	if !found {
		t.Fatal("TLS classification missing")
	}
	// Shared address conflict suppresses generic IP probing, without merging Host identity.
	x = makeExecution("alb-1.cn-shanghai.volcenginealb.com")
	x.inputSnapshot["dns"] = append(x.inputSnapshot["dns"], core.Record{Kind: "dns", Key: "cdn.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}, "cname": []string{"cdn.example.com.volcgslb.com"}}})
	if err := x.ports(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) > 0 {
		t.Fatal("shared address conflict widened probing")
	}
}

// Exercise native HTTP and TLS against a local controlled gateway.
func TestNativeCloudGatewayPathsAndSNI(t *testing.T) {
	t.Setenv("PATH", "")
	addresses, _ := net.InterfaceAddrs()
	ip := ""
	for _, a := range addresses {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip = n.IP.String()
			break
		}
	}
	if ip == "" {
		t.Skip("no non-loopback interface")
	}
	var mu sync.Mutex
	hosts := map[string]bool{}
	snis := map[string]bool{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts[r.Host] = true
		mu.Unlock()
		if r.URL.Path == "/health" {
			w.WriteHeader(401)
		} else {
			w.WriteHeader(404)
		}
		w.Write([]byte("controlled gateway fixture"))
	}))
	server.Listener.Close()
	listener, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		snis[h.ServerName] = true
		mu.Unlock()
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	pnum, _ := strconv.Atoi(port)
	c := core.DefaultCloudConfig()
	for i := range c.EntryRules {
		if c.EntryRules[i].Type == "api_gateway" {
			c.EntryRules[i].WebPorts = []int{pnum}
			c.EntryRules[i].WebPaths = []string{"/health"}
		}
	}
	p := core.DefaultPolicy()
	p.AllowPrivate = true
	p.Screenshots = false
	x := &execution{s: &Scanner{}, j: core.Job{Root: "example.test", Policy: p, CDNConfig: c}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "api.example.test", Data: map[string]any{"a": []string{ip}, "cname": []string{"id.apigateway-cn-shanghai.volceapi.com"}}}}}}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := x.web(ctx); err != nil {
		t.Fatal(err)
	}
	urls := map[string]bool{}
	for _, r := range x.result.Records {
		if r.Kind == "web" {
			urls[r.Key] = true
		}
	}
	base := "https://api.example.test:" + port
	if !urls[base] || !urls[base+"/health"] {
		t.Fatal("native HTTP lost paths or 401/404", urls, x.r.Logs)
	}
	if len(x.r.Logs) != 1 {
		t.Fatal("unexpected naked IP probe", x.r.Logs)
	}
	x.result = core.Result{Meta: map[string]any{}}
	x.r = &Runner{Dir: t.TempDir()}
	if err := x.tls(ctx); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range x.result.Records {
		if r.Kind == "tls" && r.Data["cloud_entry"] != nil {
			found = true
		}
	}
	if !found {
		t.Fatal("native TLS lost binding evidence")
	}
	mu.Lock()
	defer mu.Unlock()
	if !hosts["api.example.test:"+port] || !snis["api.example.test"] {
		t.Fatal("Host/SNI lost", hosts, snis)
	}
	for host := range hosts {
		if strings.HasPrefix(host, ip+":") {
			t.Fatal("gateway requested using naked IP", hosts)
		}
	}
}
