package scanner

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"easm/internal/core"
)

func TestSYNSelectionFallbackAndCoverage(t *testing.T) {
	bin := t.TempDir()
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo fixture; exit 0; fi
case "$SYN_FIXTURE" in
 permission) echo "Couldn't open a raw socket. Error: Operation not permitted" >&2; exit 1;;
 failure) echo 'network failed' >&2; exit 1;;
 incomplete) echo '<nmaprun><host><address addr="8.8.8.8"/><ports/></host></nmaprun>'; exit 0;;
esac
last=''
for arg in "$@"; do last="$arg"; done
case " $* " in *' -p 80,443 '*) count=1;; *) count=65534;; esac
printf '<nmaprun><host><address addr="%s"/><ports><extraports state="closed" count="%s"/><port protocol="tcp" portid="443"><state state="open"/></port></ports></host></nmaprun>\n' "$last" "$count"
`
	if err := os.WriteFile(filepath.Join(bin, "nmap"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "naabu"), []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo fixture; exit 0; fi\necho '{\"ip\":\"8.8.8.8\",\"port\":443}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	makeExecution := func() *execution {
		p := core.DefaultPolicy()
		p.Ports = "all"
		return &execution{s: &Scanner{ExternalTools: true}, j: core.Job{Policy: p}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "www.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}}}}}}
	}
	x := makeExecution()
	if err := x.portsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(x.result.Records) != 1 || x.result.Records[0].Data["scan_mode"] != "syn" || len(x.result.Completed) != 1 {
		t.Fatal(x.result)
	}
	args := strings.Join(x.r.Logs[0].Args, " ")
	for _, want := range []string{"-sS", "-p 1-65535", "--max-parallelism 500", "--max-rate 1000", "-Pn"} {
		if !strings.Contains(args, want) {
			t.Fatalf("missing %q: %s", want, args)
		}
	}
	if x.r.Logs[0].ProbeGlobalLimit != 2000 {
		t.Fatal("missing effective budget evidence")
	}
	for _, tc := range []struct {
		fixture, mode string
		fallback      bool
	}{
		{"permission", "auto", true}, {"permission", "syn", false}, {"failure", "auto", false}, {"incomplete", "auto", false},
	} {
		t.Run(tc.fixture+tc.mode, func(t *testing.T) {
			t.Setenv("SYN_FIXTURE", tc.fixture)
			x := makeExecution()
			x.j.Policy.PortScanMode = tc.mode
			err := x.portsOnce(context.Background())
			if tc.fallback {
				if err != nil || len(x.r.Logs) != 2 || x.r.Logs[1].ScanMode != "connect" || x.r.Logs[1].FallbackReason == "" {
					t.Fatal(err, x.r.Logs)
				}
				if !strings.Contains(strings.Join(x.r.Logs[1].Args, " "), "-rate 500") {
					t.Fatal("Connect worker count exceeds grant")
				}
			} else if err == nil || len(x.r.Logs) != 1 || len(x.result.Completed) != 0 {
				t.Fatal("unexpected fallback or successful checkpoint", err, x.result)
			}
		})
	}
	// The same IP uses different completion identities when mode changes.
	a := makeExecution()
	targets, _ := a.targets(context.Background())
	key := a.portCompletionKey("8.8.8.8", targets)
	a.j.Policy.PortScanMode = "connect"
	if key == a.portCompletionKey("8.8.8.8", targets) {
		t.Fatal("mode missing from completion identity")
	}
	// Shared/CDN policy is enforced before raw SYN discovery.
	x = makeExecution()
	x.j.CDNConfig = core.CDNConfig{IPRanges: []string{"8.8.8.0/24"}, ExcludeCDNPorts: true}
	if err := x.portsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	argsList := x.r.Logs[0].Args
	if argsList[slices.Index(argsList, "-p")+1] != "80,443" || x.result.Records[0].Data["shared_infrastructure"] != true {
		t.Fatal(x.r.Logs, x.result)
	}
}

func TestSYNRejectsIncompleteAndUnexpectedResults(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"empty-complete", `<host><address addr="8.8.8.8"/><ports><extraports state="filtered" count="2"/></ports></host>`, true},
		{"missing-host", ``, false},
		{"other-host", `<host><address addr="1.1.1.1"/><ports><extraports state="closed" count="2"/></ports></host>`, false},
		{"incomplete", `<host><address addr="8.8.8.8"/><ports><extraports state="closed" count="1"/></ports></host>`, false},
		{"unexpected-port", `<host><address addr="8.8.8.8"/><ports><extraports state="closed" count="1"/><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output nmapRun
			if err := xml.Unmarshal([]byte("<nmaprun>"+tc.body+"</nmaprun>"), &output); err != nil {
				t.Fatal(err)
			}
			x := &execution{}
			err := x.addSYNEndpoints(output, "8.8.8.8", "80,443", false, core.EntryAssessment{})
			if (err == nil) != tc.valid {
				t.Fatal(err)
			}
		})
	}
}
