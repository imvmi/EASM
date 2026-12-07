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
	"sync/atomic"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/testutil"
	"golang.org/x/net/dns/dnsmessage"
)

func TestRiskDNSTracesNXDOMAINWithoutConfusingMissingHost(t *testing.T) {
	lookup := func(ctx context.Context, host, resolver string, typ dnsmessage.Type) dnsEvidence {
		q := dnsEvidence{Name: host, Resolver: resolver, Type: dnsType(typ), RCode: "NXDOMAIN"}
		if host == "app.example.com" {
			q.Answers = []dnsAnswer{{Name: host, Type: "CNAME", Value: "missing.provider.test", TTL: 60}}
		}
		return q
	}
	e := checkRiskHost(context.Background(), core.Record{Key: "app.example.com"}, []string{"1.1.1.1:53", "8.8.8.8:53"}, core.DefaultPolicy(), lookup, func(context.Context) bool { return true }, 0)
	if state, _, _ := evaluateRisk(e, "dangling_cname"); state != "open" {
		t.Fatal(e)
	}
	for _, trace := range e.DNS {
		if trace.Terminal != "missing.provider.test" || len(trace.Queries) != 2 {
			t.Fatal(trace)
		}
	}
	for _, state := range []string{"inconclusive", "nodata", "loop", "resolved"} {
		copy := e
		copy.DNS = append([]dnsTrace{}, e.DNS...)
		copy.DNS[3].State = state
		if got, _, _ := evaluateRisk(copy, "dangling_cname"); got == "open" {
			t.Fatal("single conflicting lookup accepted", state)
		}
	}
	e.Wildcard = true
	if got, _, _ := evaluateRisk(e, "dangling_cname"); got == "open" {
		t.Fatal("wildcard asserted as risk")
	}
	e.Wildcard = false
	e.DNS = e.DNS[:2]
	if danglingConsensus(e.DNS) {
		t.Fatal("one round enough")
	}
	for i := range e.DNS {
		e.DNS[i].Chain = nil
	}
	if danglingConsensus(append(e.DNS, e.DNS...)) {
		t.Fatal("missing host is not dangling CNAME")
	}
}

func TestRiskDNSLoopAndNODATA(t *testing.T) {
	lookup := func(_ context.Context, h, r string, typ dnsmessage.Type) dnsEvidence {
		return dnsEvidence{Name: h, Resolver: r, RCode: "NOERROR", Answers: []dnsAnswer{{Name: h, Type: "CNAME", Value: h}}}
	}
	if v := traceDNS(context.Background(), "a.test", "r", lookup); v.State != "loop" {
		t.Fatal(v)
	}
	lookup = func(_ context.Context, h, r string, typ dnsmessage.Type) dnsEvidence {
		return dnsEvidence{Name: h, Resolver: r, RCode: "NOERROR"}
	}
	if v := traceDNS(context.Background(), "a.test", "r", lookup); v.State != "nodata" || len(v.Queries) != 3 {
		t.Fatal(v)
	}
}

func TestRiskDNSMultiHopAbsoluteNames(t *testing.T) {
	for _, chain := range [][]string{
		{"www.stepfun.com", "www.gtm.stepfun.com", "www.stepfun.com.c.vedcdnlb.com", "bd-l7-online-tob-global-v6.s.vedcdnlb.com"},
		{"mail.basemind.com", "mail.mxhichina.com", "qiye.aliyun.com", "alimail-access-agent-ay29.aliyun.com", "alimail-access-agent-ay29.aliyun.com.gds.alibabadns.com"},
		{"finstep.cn", "finstep.cn.volcgslb.com", "sx-img-ipv4.volcgtm.com"},
	} {
		t.Run(chain[0], func(t *testing.T) {
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			defer func() { conn.Close(); <-done }()
			go func() {
				defer close(done)
				buf := make([]byte, 65535)
				for {
					n, addr, err := conn.ReadFrom(buf)
					if err != nil {
						return
					}
					var q dnsmessage.Message
					if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
						continue
					}
					question := q.Questions[0]
					index := slices.Index(chain, strings.TrimSuffix(strings.ToLower(question.Name.String()), "."))
					msg := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
					if index < 0 {
						msg.RCode = dnsmessage.RCodeNameError
					} else if index < len(chain)-1 {
						// Return the remaining chain in one packet; tracing still queries each hop.
						for i := index; i < len(chain)-1; i++ {
							owner, _ := dnsmessage.NewName(strings.ToUpper(chain[i]) + ".")
							next, _ := dnsmessage.NewName(strings.ToUpper(chain[i+1]) + ".")
							msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: next}})
						}
					} else if question.Type == dnsmessage.TypeA {
						owner, _ := dnsmessage.NewName(strings.ToUpper(chain[index]) + ".")
						msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: owner, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}}}}
					}
					if wire, err := msg.Pack(); err == nil {
						conn.WriteTo(wire, addr)
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			trace := traceDNS(ctx, chain[0], conn.LocalAddr().String(), queryRiskDNS)
			if trace.State != "resolved" || trace.Terminal != chain[len(chain)-1] || !slices.Equal(trace.Chain, chain[1:]) || !slices.Equal(trace.IPs, []string{"203.0.113.5"}) || len(trace.Queries) != len(chain)+2 {
				t.Fatal("multi-hop FQDN evidence lost", trace)
			}
		})
	}
}

func TestRiskDNSWireEvidence(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		n, addr, e := conn.ReadFrom(buf)
		if e != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) != nil {
			return
		}
		name, _ := dnsmessage.NewName("missing.test.")
		soa, _ := dnsmessage.NewName("test.")
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: q.Questions, Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 120}, Body: &dnsmessage.CNAMEResource{CNAME: name}}}, Authorities: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: soa, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.SOAResource{NS: soa, MBox: soa, MinTTL: 30}}}}
		wire, e := msg.Pack()
		if e == nil {
			conn.WriteTo(wire, addr)
		}
	}()
	r := queryRiskDNS(context.Background(), "app.test", conn.LocalAddr().String(), dnsmessage.TypeCNAME)
	<-done
	if r.Error != "" || r.RCode != "NXDOMAIN" || len(r.Answers) != 1 || r.Answers[0].TTL != 120 || r.NegativeTTL != 30 || r.At.IsZero() {
		t.Fatal(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	r = queryRiskDNS(ctx, "app.test", conn.LocalAddr().String(), dnsmessage.TypeA)
	if r.Error == "" || time.Since(start) > time.Second {
		t.Fatal("cancellation not respected", r)
	}
}

func TestRiskHTTPPinsAddressAndPreservesHostWithoutFollowingRedirect(t *testing.T) {
	var redirect atomic.Bool
	seen := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect.Load() {
			http.Redirect(w, r, "http://other.invalid/", 302)
			return
		}
		seen = r.Host
		w.WriteHeader(404)
		w.Write([]byte("There isn't a GitHub Pages site here."))
	}))
	defer server.Close()
	_, p, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "http://"))
	port, _ := strconv.Atoi(p)
	policy := core.DefaultPolicy()
	policy.AllowPrivate = true
	r := probeRiskHTTPPort(context.Background(), "app.example.com", "127.0.0.1", "http", port, []string{"site.github.io"})
	if r.Error != "" || r.Rule == nil || seen != "app.example.com" || r.BodyHash == "" {
		t.Fatal(r, seen)
	}
	e := riskEvidence{HTTP: []riskHTTP{r}}
	if state, _, _ := evaluateRisk(e, "unbound_service"); state == "open" {
		t.Fatal("one response is insufficient")
	}
	e.HTTP = append(e.HTTP, r)
	if state, _, provider := evaluateRisk(e, "unbound_service"); state != "open" || provider != "github" {
		t.Fatal(e)
	}
	policy.AllowPrivate = false
	r = probeRiskHTTP(context.Background(), "app.example.com", "127.0.0.1", "http", nil, policy)
	if r.Error == "" {
		t.Fatal("policy bypassed")
	}
	redirect.Store(true)
	policy.AllowPrivate = true
	r = probeRiskHTTPPort(context.Background(), "app.example.com", "127.0.0.1", "http", port, nil)
	if r.Status != 302 || r.Error != "" {
		t.Fatal("redirect followed", r)
	}
}

func TestRiskHTTPSPreservesSNIAndRecordsCertificateFailure(t *testing.T) {
	seen := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	server.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { seen <- h.ServerName; return nil, nil }}
	server.StartTLS()
	defer server.Close()
	_, p, _ := net.SplitHostPort(strings.TrimPrefix(server.URL, "https://"))
	port, _ := strconv.Atoi(p)
	r := probeRiskHTTPPort(context.Background(), "app.example.com", "127.0.0.1", "https", port, nil)
	if r.Error == "" || r.Rule != nil {
		t.Fatal("untrusted certificate accepted as binding evidence", r)
	}
	select {
	case host := <-seen:
		if host != "app.example.com" {
			t.Fatal("SNI lost", host)
		}
	default:
		t.Fatal("no TLS handshake")
	}
}

func TestRiskStagePersistsUnresolvedCandidatesAndRecovery(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, db)
	var recovered atomic.Bool
	resolvers := []string{}
	for i := 0; i < 2; i++ {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		resolvers = append(resolvers, conn.LocalAddr().String())
		go func() {
			buf := make([]byte, 65535)
			for {
				n, addr, e := conn.ReadFrom(buf)
				if e != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
					continue
				}
				question := q.Questions[0]
				msg := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
				header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 30}
				if question.Name.String() == "example.com." {
					next, _ := dnsmessage.NewName("missing.provider.test.")
					header.Type = dnsmessage.TypeCNAME
					msg.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: next}}}
				} else if !recovered.Load() {
					msg.RCode = dnsmessage.RCodeNameError
				} else if question.Type == dnsmessage.TypeA {
					msg.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}}}}
				}
				wire, e := msg.Pack()
				if e == nil {
					conn.WriteTo(wire, addr)
				}
			}
		}()
	}
	resources := t.TempDir()
	if err := os.WriteFile(filepath.Join(resources, "resolvers.txt"), []byte(strings.Join(resolvers, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	s := &Scanner{Store: db, Resources: resources, DataDir: t.TempDir()}
	for round := 0; round < 2; round++ {
		scan, err := db.StartScan(ctx, pid, "test")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=now() WHERE scan_id=$1 AND stage NOT IN ('dns','risk')", scan); err != nil {
			t.Fatal(err)
		}
		dns, err := db.Claim(ctx, "dns")
		if err != nil || dns == nil || dns.Stage != "dns" {
			t.Fatal(dns, err)
		}
		if err = db.Finish(ctx, *dns, core.Result{Records: []core.Record{{Kind: "dns", Key: "example.com", Source: "fixture", Data: map[string]any{"status": "no_answer", "cname": []string{"missing.provider.test"}}}, {Kind: "domain", Key: "example.com", Source: "fixture"}}}, nil); err != nil {
			t.Fatal(err)
		}
		job, err := db.Claim(ctx, "risk")
		if err != nil || job == nil || job.Stage != "risk" {
			t.Fatal(job, err)
		}
		result, err := s.Execute(ctx, *job)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Records) != 1 || result.Records[0].Kind != "risk" {
			t.Fatal("unresolved CNAME candidate dropped", result)
		}
		want := "open"
		if round == 1 {
			want = "clear"
		}
		if result.Records[0].Data["status"] != want {
			t.Fatal(result.Records)
		}
		if err = db.Finish(ctx, *job, result, nil); err != nil {
			t.Fatal(err)
		}
		if err = db.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		recovered.Store(true)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM relations WHERE root_id=$1 AND type='has_risk'", root); n != 1 {
		t.Fatal("missing domain risk relation", n)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind='risk' AND data->>'status'='clear' AND data->>'first_detected' IS NOT NULL AND data->>'recovered_at' IS NOT NULL"); n != 1 {
		t.Fatal("risk lifecycle not preserved", n)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM observations o JOIN assets a ON a.id=o.asset_id WHERE a.kind='risk' AND o.root_id=$1", root); n != 2 {
		t.Fatal("history missing", n)
	}
}
