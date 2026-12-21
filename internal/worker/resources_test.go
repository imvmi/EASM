package worker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/testutil"
)

func TestResourceChangeDrainsActiveStageAndPersists(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := s.StartScan(ctx, pid, "test"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		j, err := s.Claim(ctx, "fixture")
		if err != nil || j == nil {
			t.Fatal(j, err)
		}
		r := core.Result{}
		if j.Stage == "ports" {
			r.Records = []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Source: "fixture"}}
		}
		if err := s.Finish(ctx, *j, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := testutil.Exec(ctx, s, `UPDATE jobs SET status='succeeded',finished_at=unixepoch()*1000000 WHERE stage<>'services'`); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	gate := filepath.Join(bin, "release")
	started := filepath.Join(bin, "started")
	t.Setenv("RESOURCE_TEST_GATE", gate)
	t.Setenv("RESOURCE_TEST_STARTED", started)
	script := `#!/bin/sh
case "$1" in --version) echo fixture; exit 0;; esac
touch "$RESOURCE_TEST_STARTED"
while [ ! -f "$RESOURCE_TEST_GATE" ]; do sleep 0.05; done
echo '<nmaprun><host><address addr="8.8.8.8"/><ports><extraports state="closed" count="1"/></ports></host></nmaprun>'
`
	if err := os.WriteFile(filepath.Join(bin, "nmap"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	w := &Worker{Store: s, Scanner: &scanner.Scanner{ExternalTools: true, Store: s, DataDir: t.TempDir(), ServiceProcesses: 2, TLSProcesses: 3}, Concurrency: 1}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- w.Run(runCtx) }()
	joined := false
	defer func() {
		stop()
		if !joined {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}()
	wait := func(condition func() bool) {
		t.Helper()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			if condition() {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for resource change")
			case <-ticker.C:
			}
		}
	}
	wait(func() bool { _, err := os.Stat(started); return err == nil })
	initial, configured, err := s.ExecutionResources(ctx)
	if err != nil || !configured || initial != (core.ExecutionResources{Workers: 1, NmapProcesses: 2, TLSProcesses: 3, ScreenshotProcesses: 1, StageConcurrency: core.DefaultStageConcurrency(1)}) {
		t.Fatal("deployment defaults not imported", initial, err)
	}
	// Lower an occupied process quota while increasing job concurrency. The
	// existing child must finish without cancellation or swapped permit channels.
	next := core.ExecutionResources{Workers: 2, NmapProcesses: 1, TLSProcesses: 2, ScreenshotProcesses: 2, StageConcurrency: core.DefaultStageConcurrency(2)}
	next.StageConcurrency = core.DefaultStageConcurrency(2)
	next.StageConcurrency.Services = 1
	if err := s.SaveExecutionResources(ctx, next); err != nil {
		t.Fatal(err)
	}
	wait(func() bool {
		return testutil.Count(t, s, `SELECT count(*) FROM worker_resources WHERE state='draining'`) == 1
	})
	if n := testutil.Count(t, s, `SELECT count(*) FROM jobs WHERE stage='services' AND status='running' AND attempts=1`); n != 1 {
		t.Fatal("active stage interrupted", n)
	}
	if err := os.WriteFile(gate, nil, 0600); err != nil {
		t.Fatal(err)
	}
	wait(func() bool {
		var raw []byte
		var state string
		if err := s.ReadRow(ctx, `SELECT resources,state FROM worker_resources`).Scan(&raw, &state); err != nil {
			t.Fatal(err)
		}
		var applied core.ExecutionResources
		if err := json.Unmarshal(raw, &applied); err != nil {
			t.Fatal(err)
		}
		return state == "running" && applied == next
	})
	if n := testutil.Count(t, s, `SELECT count(*) FROM jobs WHERE stage='services' AND status='succeeded' AND attempts=1`); n != 1 {
		t.Fatal("old stage did not complete normally", n)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	joined = true
	if w.Concurrency != next.Workers || w.Scanner.ServiceProcesses != next.NmapProcesses || w.Scanner.TLSProcesses != next.TLSProcesses || w.Scanner.ScreenshotProcesses != next.ScreenshotProcesses || w.Scanner.StageConcurrency != next.StageConcurrency {
		t.Fatal("reported config did not reach dispatcher/scanner")
	}
	// A later startup with other environment defaults must not overwrite a saved setting.
	restored, err := s.InitExecutionResources(ctx, core.DefaultExecutionResources())
	if err != nil || restored != next {
		t.Fatal("saved resources lost on restart", restored, err)
	}
	if n := testutil.Count(t, s, `SELECT count(*) FROM worker_resources WHERE state='stopped'`); n != 1 {
		t.Fatal("shutdown status missing")
	}
}
