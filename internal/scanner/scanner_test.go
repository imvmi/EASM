package scanner_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/testutil"
)

func TestPipelineWithRecordedToolContracts(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, db)
	dict, e := db.AddDictionary(ctx, "fixture", []byte("www\napi\n"), "test")
	if e != nil {
		t.Fatal(e)
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	p.DictionaryID = dict
	p.Retries = 0
	if _, err := testutil.Exec(ctx, db, "UPDATE projects SET policy=$2 WHERE id=$1", pid, core.JSON(p)); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	trace := filepath.Join(t.TempDir(), "trace")
	t.Setenv("EASM_FIXTURE_TRACE", trace)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	fixture := `#!/bin/sh
case "$1" in -version|--version) echo "fixture-contract-v1"; exit 0;; esac
tool=$(basename "$0")
printf '%s %s\n' "$tool" "$*" >> "$EASM_FIXTURE_TRACE"
input=''
last=''
while [ "$#" -gt 0 ]; do
 last="$1"
 case "$1" in -l) input="$2"; shift;; esac
 shift
done
case "$tool" in
subfinder) printf '%s\n' '{"host":"www.example.com","sources":["crtsh"]}' '{"host":"internal.example.com","sources":["crtsh"]}' ;;
shuffledns) if [ -n "$input" ]; then cat "$input"; else echo www.example.com; fi ;;
dnsx) while IFS= read -r host; do
 if [ "$host" = internal.example.com ]; then ip=10.0.0.8; elif [ "$host" = cert.example.com ]; then ip=${EASM_FIXTURE_CERT_IP:-8.8.8.8}; else ip=8.8.8.8; fi
 printf '{"host":"%s","a":["%s"],"status_code":"NOERROR"}\n' "$host" "$ip"
 done < "$input" ;;
naabu) if grep -q '10.0.0.8' "$input"; then echo 'private target leaked' >&2; exit 9; fi
 if [ "${EASM_FIXTURE_EMPTY_PORTS:-0}" = 1 ]; then exit 0; fi
 while IFS= read -r ip; do printf '{"ip":"%s","port":443,"protocol":"tcp"}\n' "$ip"; done < "$input" ;;
nmap) printf '<nmaprun><host><address addr="%s"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="fixture" version="1" method="probed" conf="10"/></port></ports></host></nmaprun>\n' "$last" ;;
httpx) if grep -q 'internal.example.com' "$input"; then echo 'private host leaked' >&2; exit 9; fi
 echo '{"url":"https://www.example.com:443","host":"8.8.8.8","status_code":200,"title":"Fixture","tech":["Go"]}' ;;
tlsx) if grep -q '10.0.0.8' "$input"; then echo 'private target leaked' >&2; exit 9; fi
 IFS= read -r endpoint < "$input"
 san='"www.example.com","cert.example.com","outside.test"'
 if [ "${EASM_FIXTURE_NO_NEW_SAN:-0}" = 1 ]; then san='"www.example.com"'; fi
 printf '{"ip":"%s","port":"443","fingerprint_hash":{"sha256":"fixture-cert"},"subject_cn":"www.example.com","subject_an":[%s],"not_after":"2027-01-01T00:00:00Z","tls_version":"tls13"}\n' "${endpoint%:*}" "$san" ;;
esac
`
	for _, name := range []string{"subfinder", "shuffledns", "dnsx", "naabu", "nmap", "httpx", "tlsx"} {
		if e = os.WriteFile(filepath.Join(bin, name), []byte(fixture), 0700); e != nil {
			t.Fatal(e)
		}
	}
	resources, e := filepath.Abs("../../resources")
	if e != nil {
		t.Fatal(e)
	}
	engine := scanner.Scanner{ExternalTools: true, Store: db, DataDir: t.TempDir(), Resources: resources, TLSProbe: testutil.RecordedTLS{}}
	lastResults := map[string]core.Result{}
	toolInput := func(stage, tool string) []byte {
		t.Helper()
		var input []byte
		for _, log := range lastResults[stage].Meta["commands"].([]scanner.CommandLog) {
			if log.Tool != tool {
				continue
			}
			for i, arg := range log.Args {
				if arg == "-l" && i+1 < len(log.Args) {
					raw, e := os.ReadFile(log.Args[i+1])
					if e != nil {
						t.Fatal(e)
					}
					input = append(input, raw...)
				}
			}
		}
		return input
	}
	run := func() {
		t.Helper()
		scan, e := db.StartScan(ctx, pid, "fixture")
		if e != nil {
			t.Fatal(e)
		}
		completed := 0
		for {
			j, e := db.Claim(ctx, "fixture-worker")
			if e != nil {
				t.Fatal(e)
			}
			if j == nil {
				break
			}
			result, e := engine.Execute(ctx, *j)
			if result.Timings.ScanSeconds <= 0 {
				t.Fatal("missing scanner wall-clock timing")
			}
			if logs, ok := result.Meta["commands"].([]scanner.CommandLog); ok {
				var seconds float64
				for _, log := range logs {
					seconds += log.Duration
				}
				if result.Timings.ToolSeconds != seconds {
					t.Fatal("incorrect aggregate tool timing")
				}
			}
			if e != nil {
				b, _ := json.Marshal(result.Meta)
				t.Fatalf("stage %s: %v metadata=%s", j.Stage, e, b)
			}
			if e = db.Finish(ctx, *j, result, nil); e != nil {
				t.Fatal(e)
			}
			lastResults[j.Stage] = result
			completed++
		}
		if completed != len(core.Stages) {
			t.Fatal(completed)
		}
		if e = db.Reconcile(ctx); e != nil {
			t.Fatal(e)
		}
		var status string
		if err := db.ReadRow(ctx, "SELECT status FROM scans WHERE id=$1", scan).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != "succeeded" {
			t.Fatal(status)
		}
	}
	run()
	for _, stage := range []string{"ports-feedback", "services-feedback"} {
		if len(lastResults[stage].Meta["commands"].([]scanner.CommandLog)) != 0 {
			t.Fatalf("%s repeated known IP probes", stage)
		}
	}
	if n := len(lastResults["tls-feedback"].Meta["commands"].([]scanner.CommandLog)); n != 1 {
		t.Fatalf("expected only new SNI probe: %d", n)
	}
	webInput := toolInput("web-feedback", "httpx")
	if string(webInput) != "cert.example.com\n" {
		t.Fatalf("unexpected feedback Host targets: %s", webInput)
	}
	for _, kind := range []string{"domain", "dns", "ip", "endpoint", "service", "web", "tls", "certificate", "candidate"} {
		if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind=$1", kind) == 0 {
			t.Fatalf("missing %s assets", kind)
		}
	}
	if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind='dns' AND key='cert.example.com'") != 1 {
		t.Fatal("certificate feedback did not resolve new name")
	}
	if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE kind='domain' AND key='outside.test'") != 0 {
		t.Fatal("SAN escaped root scope")
	}
	if testutil.Count(t, db, "SELECT count(*) FROM relations") < 5 {
		t.Fatal("missing evidence relationships")
	}
	before := testutil.Count(t, db, "SELECT count(*) FROM assets")
	run()
	after := testutil.Count(t, db, "SELECT count(*) FROM assets")
	if before != after {
		t.Fatalf("duplicate assets: %d -> %d", before, after)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM events WHERE category='new'"); n != 0 {
		t.Fatalf("unchanged replay created %d new events", n)
	}
	traceData, _ := os.ReadFile(trace)
	if strings.Contains(string(traceData), "-fr") || strings.Contains(string(traceData), "-tls-probe") {
		t.Fatal("unbounded tool-side expansion enabled")
	}
	t.Logf("Two complete 12-stage scans: %d unique assets, scoped certificate feedback, no duplicate new events", after)
	p.Ports = "all"
	p.PortScanMode = "connect" // This fixture exercises Naabu and incremental Connect reuse.
	if _, e = testutil.Exec(ctx, db, "UPDATE projects SET policy=$2 WHERE id=$1", pid, core.JSON(p)); e != nil {
		t.Fatal(e)
	}
	run()
	traceData, _ = os.ReadFile(trace)
	if !strings.Contains(string(traceData), "-p 1-65535") {
		t.Fatal("all TCP policy not passed to naabu")
	}
	t.Setenv("EASM_FIXTURE_NO_NEW_SAN", "1")
	run()
	for _, stage := range core.Stages {
		if strings.HasSuffix(stage, "-feedback") && len(lastResults[stage].Meta["commands"].([]scanner.CommandLog)) != 0 {
			t.Fatalf("no new certificate names, but %s started tools", stage)
		}
	}
	t.Setenv("EASM_FIXTURE_NO_NEW_SAN", "0")
	t.Setenv("EASM_FIXTURE_EMPTY_PORTS", "1")
	run()
	if len(lastResults["ports"].Completed) != 1 || len(lastResults["ports-feedback"].Meta["commands"].([]scanner.CommandLog)) != 0 {
		t.Fatal("successful empty port scan repeated in feedback")
	}
	t.Setenv("EASM_FIXTURE_EMPTY_PORTS", "0")
	t.Setenv("EASM_FIXTURE_CERT_IP", "1.1.1.1")
	run()
	ipInput := toolInput("ports-feedback", "naabu")
	if string(ipInput) != "1.1.1.1\n" {
		t.Fatalf("new certificate IP not isolated: %s", ipInput)
	}
	if logs := lastResults["services-feedback"].Meta["commands"].([]scanner.CommandLog); len(logs) != 1 || logs[0].Args[len(logs[0].Args)-1] != "1.1.1.1" {
		t.Fatalf("unexpected incremental services: %+v", logs)
	}
}
func TestRunnerTimeoutStopsProcessGroup(t *testing.T) {
	r := scanner.Runner{Dir: t.TempDir()}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, e := r.Run(ctx, "sh", "-c", "sleep 60 & wait")
	if e == nil {
		t.Fatal("timeout not reported")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("descendant kept process group alive")
	}
	if len(r.Logs) != 1 || r.Logs[0].Exit == 0 {
		t.Fatal("missing exit evidence")
	}
}
func TestRunnerMissingTool(t *testing.T) {
	r := scanner.Runner{Dir: t.TempDir()}
	_, e := r.Run(context.Background(), fmt.Sprintf("easm-nonexistent-%d", time.Now().UnixNano()))
	if e == nil {
		t.Fatal("missing tool reported success")
	}
}
