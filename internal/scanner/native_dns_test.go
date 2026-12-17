package scanner

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"easm/internal/core"
	"golang.org/x/net/dns/dnsmessage"
)

// UDP deliberately truncates all replies; successful records must come from
// the TCP retry on the same configured resolver, with no executable or system DNS.
func nativeDNSFixture(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		tcp.Close()
		t.Fatal(err)
	}
	var calls atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil {
				continue
			}
			q.Response = true
			q.Truncated = true
			raw, _ := q.Pack()
			udp.WriteTo(raw, peer)
		}
	}()
	go func() {
		defer wg.Done()
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(time.Second))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, raw); err != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(raw) != nil || len(q.Questions) != 1 {
					return
				}
				calls.Add(1)
				question := q.Questions[0]
				host := strings.TrimSuffix(question.Name.String(), ".")
				typ := question.Type
				q.Response = true
				q.RecursionAvailable = true
				add := func(owner string, typ dnsmessage.Type, body dnsmessage.ResourceBody) {
					name, _ := dnsmessage.NewName(owner + ".")
					q.Answers = append(q.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Type: typ, Class: dnsmessage.ClassINET, TTL: 60}, Body: body})
				}
				switch {
				case host == "error.example.test":
					q.RCode = dnsmessage.RCodeServerFailure
				case host == "alias.example.test":
					name, _ := dnsmessage.NewName("origin.example.test.")
					add(host, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name})
				case host == "loop.example.test":
					name, _ := dnsmessage.NewName(host + ".")
					add(host, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: name})
				case host == "origin.example.test":
					switch typ {
					case dnsmessage.TypeA:
						add(host, typ, &dnsmessage.AResource{A: [4]byte{8, 8, 8, 8}})
						add("unrelated.test", typ, &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}})
					case dnsmessage.TypeAAAA:
						add(host, typ, &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88}})
					case dnsmessage.TypeTXT:
						add(host, typ, &dnsmessage.TXTResource{TXT: []string{"part one", " part two"}})
					case dnsmessage.TypeNS:
						name, _ := dnsmessage.NewName("ns.example.test.")
						add(host, typ, &dnsmessage.NSResource{NS: name})
					case dnsmessage.TypeMX:
						name, _ := dnsmessage.NewName("mail.example.test.")
						add(host, typ, &dnsmessage.MXResource{Pref: 10, MX: name})
					}
				case strings.HasSuffix(host, ".dev.example.test"):
					if typ == dnsmessage.TypeA {
						add(host, typ, &dnsmessage.AResource{A: [4]byte{9, 9, 9, 9}})
					}
				default:
					q.RCode = dnsmessage.RCodeNameError
				}
				raw, _ = q.Pack()
				wire := append([]byte{byte(len(raw) >> 8), byte(len(raw))}, raw...)
				conn.Write(wire)
			}()
		}
	}()
	t.Cleanup(func() { udp.Close(); tcp.Close(); wg.Wait() })
	return tcp.Addr().String(), &calls
}

func TestNativeDNSWireCNAMEWildcardErrorsAndEmptyPATH(t *testing.T) {
	t.Setenv("PATH", "")
	address, calls := nativeDNSFixture(t)
	p := core.DefaultPolicy()
	p.Rate = 10000
	p.Concurrency = 8
	x := &execution{s: &Scanner{}, j: core.Job{Root: "example.test", Policy: p}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}}
	results := map[string]nativeDNSResult{}
	names := []string{"alias.example.test", "missing.example.test", "app.dev.example.test", "error.example.test", "loop.example.test"}
	err := x.scanNativeDNSWith(context.Background(), names, false, []string{address}, queryRiskDNS, func(result nativeDNSResult) { results[result.Host] = result; x.addNativeDNS(result) })
	if err == nil || !strings.Contains(err.Error(), "incomplete for 2 names") {
		t.Fatal(err)
	}
	alias := results[names[0]]
	if alias.Status != "resolved" || len(alias.Records["a"]) != 1 || alias.Records["a"][0] != "8.8.8.8" || len(alias.Records["aaaa"]) != 1 || alias.Wildcard {
		t.Fatalf("alias result: %+v", alias)
	}
	for kind, want := range map[string]string{"txt": "part one part two", "mx": "mail.example.test", "ns": "ns.example.test", "cname": "origin.example.test"} {
		if got := alias.Records[kind]; len(got) != 1 || got[0] != want {
			t.Fatal(kind, got)
		}
	}
	if results[names[1]].Status != "no_answer" || results[names[2]].WildcardStatus != "suspected" || results[names[3]].Status != "inconclusive" {
		t.Fatal(results)
	}
	if calls.Load() < 20 {
		t.Fatal("TCP fallback not exercised", calls.Load())
	}
	if len(x.r.Logs) != 1 || x.r.Logs[0].Engine != "go" || x.r.Logs[0].Exit != -1 {
		t.Fatal(x.r.Logs)
	}
	file, err := os.Open(filepath.Join(x.r.Dir, x.r.Logs[0].Stdout))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	baselines := 0
	for {
		var r nativeDNSResult
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if r.WildcardStatus == "baseline" {
			baselines++
		}
		if len(r.Queries) == 0 {
			t.Fatal("missing query evidence")
		}
	}
	if baselines != 6 {
		t.Fatal("root and nested wildcard baselines", baselines)
	}
	for _, r := range x.result.Records {
		if r.Kind == "dns" && r.Key == names[3] && len(stringsOf(r.Data["a"])) > 0 {
			t.Fatal("failed lookup admitted addresses")
		}
	}
}

func TestNativeDNSFailoverCancellationAndEvidenceFailure(t *testing.T) {
	p := core.DefaultPolicy()
	p.Concurrency = 4
	p.Rate = 10000
	newExecution := func() *execution {
		return &execution{s: &Scanner{}, j: core.Job{Root: "example.test", Policy: p}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}}
	}
	var calls atomic.Int64
	lookup := func(ctx context.Context, name, resolver string, typ dnsmessage.Type) dnsEvidence {
		calls.Add(1)
		q := dnsEvidence{Name: name, Resolver: resolver, Type: dnsType(typ), RCode: "NXDOMAIN"}
		if resolver == "bad" {
			q.RCode = "SERVFAIL"
		}
		return q
	}
	x := newExecution()
	if err := x.scanNativeDNSWith(context.Background(), []string{"example.test"}, false, []string{"bad", "good"}, lookup, func(r nativeDNSResult) {
		if r.Status != "no_answer" || len(r.Queries) != 12 {
			t.Fatal(r)
		}
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- newExecution().scanNativeDNSWith(ctx, []string{"example.test"}, false, []string{"slow"}, func(ctx context.Context, name, resolver string, typ dnsmessage.Type) dnsEvidence {
			started <- struct{}{}
			<-ctx.Done()
			return dnsEvidence{Error: ctx.Err().Error()}
		}, func(nativeDNSResult) {})
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("lookup outlived cancellation")
	}
	x = newExecution()
	if err := os.Mkdir(filepath.Join(x.r.Dir, "000-native-dns.stdout"), 0700); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if err := x.scanNativeDNSWith(context.Background(), []string{"example.test"}, false, []string{"good"}, lookup, func(nativeDNSResult) { t.Error("emitted without evidence") }); err == nil {
		t.Fatal("evidence write failure ignored")
	}
	if calls.Load() != before {
		t.Fatal("network started despite evidence creation failure")
	}
}
