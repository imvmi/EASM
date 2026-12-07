package scanner

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestRealToolsSYNDiscovery(t *testing.T) {
	if os.Getenv("EASM_REAL_TOOLS") != "1" {
		t.Skip("set EASM_REAL_TOOLS=1 inside the scanner image")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	open := listener.Addr().(*net.TCPAddr).Port
	closedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := closedListener.Addr().(*net.TCPAddr).Port
	closedListener.Close()
	p := core.DefaultPolicy()
	p.PortScanMode = "syn"
	x := &execution{s: &Scanner{}, j: core.Job{Policy: p}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	selection := strconv.Itoa(open) + "," + strconv.Itoa(closed)
	err = x.synPorts(ctx, []string{"127.0.0.1"}, selection, nil, 2000)
	if err != nil {
		for _, log := range x.r.Logs {
			raw, _ := os.ReadFile(filepath.Join(x.r.Dir, log.Stderr))
			t.Log(string(raw))
		}
		t.Fatal(err)
	}
	if len(x.result.Records) != 1 || x.result.Records[0].Key != net.JoinHostPort("127.0.0.1", strconv.Itoa(open)) {
		t.Fatalf("SYN open/closed classification failed: %+v", x.result)
	}
	if !strings.Contains(strings.Join(x.r.Logs[0].Args, " "), "--max-parallelism 2000") {
		t.Fatal(x.r.Logs)
	}
	t.Logf("non-root SYN discovered open port %d and excluded closed port %d", open, closed)
}

// Opt-in: runs genuine binaries against HTTP/TLS/DNS services created by this test.
// Passive discovery is seeded instead of querying third-party providers.
func TestRealToolsLocalServices(t *testing.T) {
	if os.Getenv("EASM_REAL_TOOLS") != "1" {
		t.Skip("set EASM_REAL_TOOLS=1 inside the scanner image")
	}
	for _, tool := range []string{"subfinder", "shuffledns", "massdns", "dnsx", "naabu", "nmap", "httpx", "tlsx"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Fatal(e)
		}
	}
	ip := ""
	interfaces, _ := net.InterfaceAddrs()
	for _, a := range interfaces {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			ip = n.IP.String()
			break
		}
	}
	if ip == "" {
		t.Fatal("no non-loopback interface")
	}
	var mu sync.Mutex
	hosts := map[string]bool{}
	snis := map[string]bool{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts[r.Host] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Server", "EASM-Fixture")
		w.Write([]byte("<html><title>EASM controlled fixture</title></html>"))
	})
	listener, e := net.Listen("tcp", net.JoinHostPort(ip, "8080"))
	if e != nil {
		t.Fatal(e)
	}
	httpServer := httptest.NewUnstartedServer(handler)
	httpServer.Listener.Close()
	httpServer.Listener = listener
	httpServer.Start()
	defer httpServer.Close()
	privateKey, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.smoke.test"}, DNSNames: []string{"www.smoke.test", "cert.smoke.test", "outside.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)}))
	if e != nil {
		t.Fatal(e)
	}
	listener, e = net.Listen("tcp", net.JoinHostPort(ip, "8443"))
	if e != nil {
		t.Fatal(e)
	}
	tlsServer := httptest.NewUnstartedServer(handler)
	tlsServer.Listener.Close()
	tlsServer.Listener = listener
	tlsServer.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		snis[h.ServerName] = true
		mu.Unlock()
		return nil, nil
	}}
	tlsServer.StartTLS()
	defer tlsServer.Close()
	_, closeDNS, e := snapshotResolverAt([]target{{Host: "smoke.test", IP: ip}, {Host: "www.smoke.test", IP: ip}, {Host: "cert.smoke.test", IP: ip}}, "127.0.0.1:53")
	if e != nil {
		t.Fatal(e)
	}
	defer closeDNS()
	resources := t.TempDir()
	raw, e := os.ReadFile("../../resources/nmap-top1000-tcp.txt")
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(resources, "nmap-top1000-tcp.txt"), raw, 0600)
	os.WriteFile(filepath.Join(resources, "resolvers.txt"), []byte("127.0.0.1\n"), 0600)
	db := testutil.DB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pid, root := testutil.Project(t, db)
	db.DB.Exec(ctx, "UPDATE roots SET name='smoke.test' WHERE id=$1", root)
	dict, e := db.AddDictionary(ctx, "smoke", []byte("www\nmissing\n"), "controlled fixture")
	if e != nil {
		t.Fatal(e)
	}
	policy := core.DefaultPolicy()
	policy.Schedule = "manual"
	policy.DictionaryID = dict
	policy.AllowPrivate = true
	policy.Rate = 1000
	policy.Retries = 0
	policy.Concurrency = 10
	db.DB.Exec(ctx, "UPDATE projects SET policy=$2 WHERE id=$1", pid, core.JSON(policy))
	_, e = db.StartScan(ctx, pid, "real-tools-test")
	if e != nil {
		t.Fatal(e)
	}
	engine := Scanner{Store: db, DataDir: t.TempDir(), Resources: resources}
	for i := 0; i < len(core.Stages); i++ {
		j, e := db.Claim(ctx, "real-tools-test")
		if e != nil || j == nil {
			t.Fatalf("claim: %v %v", j, e)
		}
		var result core.Result
		if j.Stage == "passive" {
			result = core.Result{Records: []core.Record{{Kind: "domain", Key: "smoke.test", Source: "controlled seed", Data: map[string]any{}}}}
		} else {
			result, e = engine.Execute(ctx, *j)
		}
		if e != nil {
			t.Logf("meta: %s", core.JSON(result.Meta))
			for _, log := range result.Meta["commands"].([]CommandLog) {
				b, _ := os.ReadFile(filepath.Join(result.Meta["raw_path"].(string), log.Stderr))
				t.Logf("%s stderr: %s", log.Tool, b)
			}
			t.Fatal(j.Stage, e)
		}
		if e = db.Finish(ctx, *j, result, nil); e != nil {
			t.Fatal(e)
		}
		t.Logf("%s: %d records", j.Stage, len(result.Records))
	}
	for _, kind := range []string{"domain", "dns", "endpoint", "service", "web", "certificate", "tls", "candidate"} {
		if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind=$1", kind) == 0 {
			t.Errorf("no %s assets", kind)
		}
	}
	if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind='dns' AND key='cert.smoke.test'") != 1 {
		t.Error("certificate feedback missing")
	}
	mu.Lock()
	defer mu.Unlock()
	if !hosts["www.smoke.test:8080"] {
		t.Errorf("HTTP Host not preserved: %v", hosts)
	}
	if !snis["www.smoke.test"] {
		t.Errorf("TLS SNI not preserved: %v", snis)
	}
}
