package scanner_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/testutil"
)

func TestDurablePipelineSharesIPWorkAndPreservesHostBackends(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, e := s.DB.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,'other.test')", pid); e != nil {
		t.Fatal(e)
	}
	p := core.DefaultPolicy()
	p.Ports = "all"
	p.PortScanMode = "connect"
	p.Retries = 0
	if _, e := s.DB.Exec(ctx, "UPDATE projects SET policy=$2 WHERE id=$1", pid, core.JSON(p)); e != nil {
		t.Fatal(e)
	}
	bin, artifacts := t.TempDir(), t.TempDir()
	trace, marker := filepath.Join(artifacts, "trace"), filepath.Join(artifacts, "enriched")
	t.Setenv("EASM_PIPE_TRACE", trace)
	t.Setenv("EASM_PIPE_MARKER", marker)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
case "$1" in -version|--version) echo pipeline-fixture-v1;exit 0;;esac
tool=$(basename "$0"); input='';sni='';allow='';last='';ports=''
printf '%s %s\n' "$tool" "$*" >> "$EASM_PIPE_TRACE"
while [ "$#" -gt 0 ];do last="$1";case "$1" in -l) input="$2";shift;;-sni) sni="$2";shift;;-allow) allow="$2";shift;;-ports) ports="$2";shift;;esac;shift;done
case "$tool" in
naabu)
 ip=$(cat "$input")
 if [ "$ip" = '8.8.8.8' ];then
  n=0;while [ ! -f "$EASM_PIPE_MARKER" ];do n=$((n+1));if [ "$n" -gt 60 ];then echo 'downstream did not start before remaining ports completed' >&2;exit 9;fi;sleep 0.05;done
 fi
 printf '{"ip":"%s","port":443}\n' "$ip";;
nmap)
 touch "$EASM_PIPE_MARKER"
 printf '<nmaprun><host><address addr="%s"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>\n' "$last";;
tlsx)
 endpoint=$(head -1 "$input")
 printf '{"ip":"%s","port":"443","fingerprint_hash":{"sha256":"cert-%s"},"subject_an":["%s"]}\n' "${endpoint%:*}" "$sni" "$sni";;
httpx)
 [ "$ports" = 'http:443,http:80,https:443,https:80' ] || exit 8
 while IFS= read -r host;do case "$host" in *:*) echo 'explicit port breaks httpx -pa' >&2;exit 9;;esac;while IFS= read -r ip;do printf '{"url":"https://%s","host":"%s","status_code":200}\n' "$host" "$ip";done < "$allow";done < "$input";;
esac
`
	for _, tool := range []string{"naabu", "nmap", "httpx", "tlsx"} {
		if e := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0700); e != nil {
			t.Fatal(e)
		}
	}
	engine := scanner.Scanner{ExternalTools: true, Store: s, DataDir: t.TempDir(), ServiceProcesses: 2, TLSProcesses: 2, TLSProbe: testutil.RecordedTLS{}}
	scan, e := s.StartScan(ctx, pid, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	for {
		j, e := s.Claim(ctx, "pipeline-fixture")
		if e != nil {
			t.Fatal(e)
		}
		if j == nil {
			break
		}
		r := core.Result{}
		if j.Stage == "dns" {
			r.Records = []core.Record{{Kind: "dns", Key: j.Root, Source: "fixture", Data: map[string]any{"a": []string{"1.1.1.1"}}}, {Kind: "dns", Key: "multi." + j.Root, Source: "fixture", Data: map[string]any{"a": []string{"1.1.1.1", "8.8.8.8"}}}}
		} else if j.Stage != "passive" && j.Stage != "bruteforce" && j.Stage != "dns-feedback" {
			r, e = engine.Execute(ctx, *j)
			if e != nil {
				t.Fatalf("%s %s: %v %+v", j.Root, j.Stage, e, r.Meta)
			}
		}
		if e = s.Finish(ctx, *j, r, nil); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scans WHERE id=$1 AND status='succeeded'", scan); n != 1 {
		t.Fatal("pipeline unfinished")
	}
	raw, e := os.ReadFile(trace)
	if e != nil {
		t.Fatal(e)
	}
	counts := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		counts[strings.Fields(line)[0]]++
	}
	if counts["naabu"] != 2 || counts["nmap"] != 2 {
		t.Fatalf("shared IP work repeated: %+v\n%s", counts, raw)
	}
	if counts["tlsx"] != 6 {
		t.Fatalf("Host/SNI contexts merged or repeated: %+v", counts)
	}
	for _, root := range []string{"example.com", "other.test"} {
		if !strings.Contains(string(raw), "-sni "+root) || !strings.Contains(string(raw), "-sni multi."+root) {
			t.Fatal("SNI context missing", root)
		}
		if n := testutil.Count(t, s, "SELECT count(*) FROM assets WHERE kind='web' AND key=$1 AND jsonb_array_length(data->'backends')=2", "https://multi."+root); n != 1 {
			t.Fatal("HTTP backend set split", root)
		}
	}
	if n := testutil.Count(t, s, `SELECT count(DISTINCT o.root_id) FROM observations o JOIN assets a ON a.id=o.asset_id WHERE a.kind='service' AND a.key='1.1.1.1:443'`); n != 2 {
		t.Fatal("reused probe lost root provenance")
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM probe_tasks WHERE scan_id=$1 AND kind IN ('ports','services') AND status='succeeded'", scan); n != 4 {
		t.Fatal("IP checkpoints missing", n)
	}
	t.Logf("scan=%d: calls=%v; downstream marker observed before second port task completed; both multi-host backend sets retained", scan, counts)
	// Durable task evidence is visible even before parent ingestion and survives
	// constructing a fresh scanner instance (no process-local cache involved).
	if n := testutil.Count(t, s, "SELECT count(*) FROM probe_task_attempts WHERE status='succeeded'"); n < 10 {
		t.Fatal(fmt.Sprintf("attempt evidence missing: %d", n))
	}
}

func TestNewScannerResumesSuccessfulTargetsAfterPartialFailure(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	p := core.DefaultPolicy()
	p.Ports = "all"
	p.PortScanMode = "connect"
	p.Retries = 1
	if _, e := s.DB.Exec(ctx, "UPDATE projects SET policy=$2 WHERE id=$1", pid, core.JSON(p)); e != nil {
		t.Fatal(e)
	}
	bin, data := t.TempDir(), t.TempDir()
	trace, failed := filepath.Join(data, "trace"), filepath.Join(data, "failed-once")
	t.Setenv("EASM_RESUME_TRACE", trace)
	t.Setenv("EASM_RESUME_FAIL", failed)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	script := `#!/bin/sh
case "$1" in -version|--version) echo resume-fixture;exit 0;;esac
tool=$(basename "$0");input='';last=''
while [ "$#" -gt 0 ];do last="$1";case "$1" in -l) input="$2";shift;;esac;shift;done
case "$tool" in
naabu)
 ip=$(cat "$input");echo "$ip" >> "$EASM_RESUME_TRACE"
 if [ "$ip" = '8.8.8.8' ] && [ ! -f "$EASM_RESUME_FAIL" ];then touch "$EASM_RESUME_FAIL";exit 7;fi
 printf '{"ip":"%s","port":443}\n' "$ip";;
nmap) printf '<nmaprun><host><address addr="%s"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>\n' "$last";;
esac
`
	for _, tool := range []string{"naabu", "nmap", "httpx", "tlsx"} {
		if e := os.WriteFile(filepath.Join(bin, tool), []byte(script), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.StartScan(ctx, pid, "resume"); e != nil {
		t.Fatal(e)
	}
	var job *core.Job
	for i := 0; i < 4; i++ {
		j, e := s.Claim(ctx, "resume")
		if e != nil || j == nil {
			t.Fatal(j, e)
		}
		if j.Stage == "ports" {
			job = j
			break
		}
		r := core.Result{}
		if j.Stage == "dns" {
			r.Records = []core.Record{{Kind: "dns", Key: j.Root, Source: "fixture", Data: map[string]any{"a": []string{"1.1.1.1", "8.8.8.8"}}}}
		}
		if e = s.Finish(ctx, *j, r, nil); e != nil {
			t.Fatal(e)
		}
	}
	if job == nil {
		t.Fatal("ports not ready")
	}
	first := &scanner.Scanner{ExternalTools: true, Store: s, DataDir: data}
	r, runErr := first.Execute(ctx, *job)
	if runErr == nil {
		t.Fatal("failure fixture not exercised")
	}
	if e := s.Finish(ctx, *job, r, runErr); e != nil {
		t.Fatal(e)
	}
	if _, e := s.DB.Exec(ctx, "UPDATE jobs SET available_at=clock_timestamp() WHERE id=$1", job.ID); e != nil {
		t.Fatal(e)
	}
	retry, e := s.Claim(ctx, "new-worker")
	if e != nil || retry == nil || retry.ID != job.ID || retry.Generation <= job.Generation {
		t.Fatal("retry not fenced", retry, e)
	}
	second := &scanner.Scanner{ExternalTools: true, Store: s, DataDir: data}
	r, e = second.Execute(ctx, *retry)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(ctx, *retry, r, nil); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(trace)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Count(string(raw), "1.1.1.1\n") != 1 || strings.Count(string(raw), "8.8.8.8\n") != 2 {
		t.Fatalf("successful target re-executed after restart: %s", raw)
	}
	if len(r.Completed) != 2 {
		t.Fatal("cached completion lost", r.Completed)
	}
	for _, log := range r.Meta["commands"].([]scanner.CommandLog) {
		if log.Cached && log.Stdout != "" {
			if _, e = os.Stat(filepath.Join(data, "runs", fmt.Sprint(retry.ScanID), fmt.Sprint(retry.ID), fmt.Sprint(retry.Generation), log.Stdout)); e != nil {
				t.Fatal("cached artifact not restored", e)
			}
		}
	}
	t.Logf("fresh Scanner resumed generation %d: naabu targets=%q (successful IP once, failed IP twice)", retry.Generation, string(raw))
}
