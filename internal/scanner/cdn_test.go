package scanner

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"easm/internal/core"
)

func TestCDNPolicyControlsToolsAndPreservesWebTargets(t *testing.T) {
	ctx := context.Background()
	bin := t.TempDir()
	for name, script := range map[string]string{
		"naabu": `#!/bin/sh
case "$1" in -version) echo fixture; exit 0;; esac
echo '{"ip":"8.8.8.8","port":443,"cdn":true,"cdn-name":"fixture"}'
`,
		"nmap": `#!/bin/sh
case "$1" in --version) echo fixture; exit 0;; esac
echo '<nmaprun><host><address addr="8.8.8.8"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>'
`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	c := core.DefaultCloudConfig()
	c.CNAMESuffixes = []string{"cdn.example.net"}
	c.IPRanges = []string{"1.1.1.0/24"}
	dns := []core.Record{{Kind: "dns", Key: "www.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}, "cname": []string{"edge.cdn.example.net"}}},
		{Kind: "dns", Key: "api.example.com", Data: map[string]any{"a": []string{"1.1.1.1"}}}}
	makeExecution := func(cfg core.CDNConfig) *execution {
		p := core.DefaultPolicy()
		p.Ports = "all"
		p.PortScanMode = "connect"
		return &execution{s: &Scanner{ExternalTools: true}, j: core.Job{Policy: p, CDNConfig: cfg}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": dns}}
	}
	x := makeExecution(c)
	if err := x.ports(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) != 0 || len(x.result.Meta["skipped_shared_ips"].([]string)) != 2 {
		t.Fatal("shared IPs reached port pipeline", x.result)
	}
	ports, targets, err := x.endpointTargets(ctx)
	if err != nil || len(targets) != 2 || !targets[0].Shared || !targets[1].Shared || !slices.Contains(ports["8.8.8.8"], "443") {
		t.Fatal("shared Web/TLS targets lost", ports, targets, err)
	}
	mixed := makeExecution(c)
	mixed.inputSnapshot["dns"] = []core.Record{{Kind: "dns", Key: "mixed.example.com", Data: map[string]any{"a": []string{"1.1.1.1", "9.9.9.9"}}}}
	mixedTargets, err := mixed.targets(ctx)
	if err != nil || len(mixedTargets) != 2 || !mixedTargets[0].Shared || mixedTargets[1].Shared {
		t.Fatal("IP rule incorrectly classified unrelated backend", mixedTargets, err)
	}
	// Every switch controls actual command invocation, not just a UI label.
	c.SkipSharedPorts = false
	x = makeExecution(c)
	x.inputSnapshot["dns"] = dns[:1]
	if err := x.portsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) != 1 || !slices.Contains(x.r.Logs[0].Args, "-ec") || len(x.result.Records) != 1 || x.result.Records[0].Data["shared_infrastructure"] != true {
		t.Fatal("Naabu exclusion or provenance missing", x.result, x.r.Logs)
	}
	endpoint := x.result.Records[0]
	oldKey := x.taskKey("ports", "8.8.8.8")
	c.ExcludeCDNPorts = false
	x = makeExecution(c)
	x.inputSnapshot["dns"] = dns[:1]
	if err := x.portsOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(x.r.Logs[0].Args, "-ec") || x.taskKey("ports", "8.8.8.8") == oldKey {
		t.Fatal("policy not included in tool/cache identity")
	}
	for _, data := range []map[string]any{{"cdn": true}, {"shared_infrastructure": true}} {
		x = makeExecution(c)
		endpoint.Data = data
		x.inputSnapshot["endpoint"] = []core.Record{endpoint}
		if err := x.services(ctx); err != nil {
			t.Fatal(err)
		}
		if len(x.r.Logs) != 0 {
			t.Fatal("CDN endpoint reached Nmap")
		}
	}
	c.SkipCDNServices = false
	x = makeExecution(c)
	x.inputSnapshot["endpoint"] = []core.Record{endpoint}
	if err := x.services(ctx); err != nil {
		t.Fatal(err)
	}
	if len(x.r.Logs) != 1 || x.r.Logs[0].Tool != "nmap" {
		t.Fatal("explicit service probing did not run", x.r.Logs)
	}
}
