package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
)

func localFixture(t *testing.T) (*Store, int64, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	s, err := OpenLocal(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Bootstrap(ctx, "admin", "local-test-password", ""); err != nil {
		t.Fatal(err)
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	project, err := s.CreateProject(ctx, "local", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRoots(ctx, project, []string{"first.test", "second.test"}); err != nil {
		t.Fatal(err)
	}
	return s, project, dir
}

func TestLocalStoreEvidenceIsolationAndLateRelations(t *testing.T) {
	s, project, _ := localFixture(t)
	ctx := context.Background()
	scan, err := s.StartScan(ctx, project, "test")
	if err != nil {
		t.Fatal(err)
	}
	roots := map[string]int64{}
	// Finish the real persisted DAG, with shared identities but root-specific evidence.
	for {
		j, err := s.Claim(ctx, "test")
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			break
		}
		roots[j.Root] = j.RootID
		r := core.Result{}
		switch j.Stage {
		case "passive":
			r.Records = []core.Record{{Kind: "domain", Key: j.Root, Source: "fixture", Data: map[string]any{"name": j.Root}}}
		case "dns":
			inputs, err := s.Inputs(ctx, *j, "domain")
			if err != nil || len(inputs) != 1 || inputs[0].Key != j.Root {
				t.Fatal("cross-root inputs", inputs, err)
			}
			r.Records = []core.Record{{Kind: "ip", Key: "192.0.2.10", Source: "dns", Data: map[string]any{"root": j.Root}}}
			r.Edges = []core.Edge{{FromKind: "domain", FromKey: j.Root, ToKind: "ip", ToKey: "192.0.2.10", Type: "resolves_to"}, {FromKind: "ip", FromKey: "192.0.2.10", ToKind: "endpoint", ToKey: "192.0.2.10:443", Type: "exposes"}}
		case "ports":
			r.Records = []core.Record{{Kind: "endpoint", Key: "192.0.2.10:443", Source: "fixture", Data: map[string]any{"ip": "192.0.2.10", "port": 443, "root": j.Root}}}
			r.Completed = []core.Probe{{Kind: "ports", Key: "192.0.2.10"}}
		}
		if err := s.Finish(ctx, *j, r, nil); err != nil {
			t.Fatal(j.Stage, err)
		}
	}
	if err := s.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.ReadRow(ctx, "SELECT status FROM scans WHERE id=$1", scan).Scan(&status); err != nil || status != "succeeded" {
		t.Fatal(status, err)
	}
	for name, root := range roots {
		var evidence string
		if err := s.ReadRow(ctx, `SELECT json_extract(c.data,'$.root') FROM asset_current c JOIN assets a ON a.id=c.asset_id WHERE c.root_id=$1 AND a.kind='ip'`, root).Scan(&evidence); err != nil || evidence != name {
			t.Fatal("root evidence leaked", name, evidence, err)
		}
		var relations int
		if err := s.ReadRow(ctx, "SELECT count(*) FROM relations WHERE root_id=$1", root).Scan(&relations); err != nil || relations != 2 {
			t.Fatal("late relation lost", relations, err)
		}
	}
	var assets, pending int
	if err := s.ReadRow(ctx, "SELECT count(*) FROM assets").Scan(&assets); err != nil || assets != 4 {
		t.Fatal("shared assets not deduplicated", assets, err)
	}
	if err := s.ReadRow(ctx, "SELECT count(*) FROM pending_relations").Scan(&pending); err != nil || pending != 0 {
		t.Fatal("resolved edges retained", pending, err)
	}
	// Indexed parameters must retain their numeric meaning even out of order.
	rows, err := s.Query(ctx, "SELECT $2 AS second,$1 AS first,$2 AS repeated", int64(7), int64(13))
	if err != nil || len(rows) != 1 || rows[0]["first"] != int64(7) || rows[0]["second"] != int64(13) || rows[0]["repeated"] != int64(13) {
		t.Fatal(rows, err)
	}
}

func TestLocalStoreRestartProbeFencingAndReuse(t *testing.T) {
	s, project, dir := localFixture(t)
	ctx := context.Background()
	if _, err := s.StartScan(ctx, project, "test"); err != nil {
		t.Fatal(err)
	}
	old, err := s.Claim(ctx, "old")
	if err != nil || old == nil {
		t.Fatal(old, err)
	}
	task, err := s.AcquireProbeTask(ctx, *old, "ports", "shared-ip-policy")
	if err != nil || task.State != "claimed" {
		t.Fatal(task, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenLocal(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	called := core.Result{Records: []core.Record{{Kind: "ip", Key: "192.0.2.99", Source: "late"}}}
	if err := s.Finish(ctx, *old, called, nil); !errors.Is(err, sqlite.ErrLeaseLost) {
		t.Fatal("late ingest admitted", err)
	}
	if err := s.FinishProbeTask(ctx, *old, task, core.Result{}, nil); err == nil {
		t.Fatal("late probe admitted")
	}
	j, err := s.Claim(ctx, "new")
	if err != nil || j == nil || j.ID != old.ID || j.Generation != old.Generation+1 {
		t.Fatal(j, err)
	}
	newTask, err := s.AcquireProbeTask(ctx, *j, "ports", "shared-ip-policy")
	if err != nil || newTask.State != "claimed" || newTask.Token <= task.Token {
		t.Fatal(newTask, err)
	}
	if err := s.FinishProbeTask(ctx, *j, newTask, called, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, *j, core.Result{}, nil); err != nil {
		t.Fatal(err)
	}
	next, err := s.Claim(ctx, "consumer")
	if err != nil || next == nil {
		t.Fatal(next, err)
	}
	cached, err := s.AcquireProbeTask(ctx, *next, "ports", "shared-ip-policy")
	if err != nil || cached.State != "succeeded" || cached.ID != task.ID || len(cached.Result.Records) != 1 {
		t.Fatal("checkpoint not reused", cached, err)
	}
	var assets int
	if err := s.ReadRow(ctx, "SELECT count(*) FROM assets").Scan(&assets); err != nil || assets != 0 {
		t.Fatal("late writer polluted assets", assets, err)
	}
}

func TestLocalStoreFailedIngestRollsBackAndRetryHidesOldGeneration(t *testing.T) {
	s, project, _ := localFixture(t)
	ctx := context.Background()
	if _, err := s.StartScan(ctx, project, "test"); err != nil {
		t.Fatal(err)
	}
	j, err := s.Claim(ctx, "test")
	if err != nil || j == nil {
		t.Fatal(j, err)
	}
	// Force a late database error after the asset/observation writes.
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'fixture failure'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := core.Result{Records: []core.Record{{Kind: "domain", Key: "www.first.test", Source: "test", Data: map[string]any{"name": "www.first.test"}}}}
	if err := s.Finish(ctx, *j, r, nil); err == nil {
		t.Fatal("expected ingest failure")
	}
	for _, table := range []string{"assets", "observations", "asset_current", "events", "baselines"} {
		var count int
		if err := s.ReadRow(ctx, "SELECT count(*) FROM "+table).Scan(&count); err != nil || count != 0 {
			t.Fatal("partial transaction", table, count, err)
		}
	}
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, "DROP TRIGGER reject_event"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, *j, r, fmt.Errorf("retryable timeout")); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.ReadRow(ctx, "SELECT count(*) FROM asset_current").Scan(&count); err != nil || count != 0 {
		t.Fatal("pending retry became current", count, err)
	}
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE jobs SET available_at=? WHERE id=?", sqlite.Timestamp(time.Now().Add(-time.Second)), j.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	next, err := s.Claim(ctx, "retry")
	if err != nil || next == nil || next.ID != j.ID {
		t.Fatal(next, err)
	}
	if err := s.Finish(ctx, *next, core.Result{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadRow(ctx, "SELECT count(*) FROM asset_current").Scan(&count); err != nil || count != 0 {
		t.Fatal("abandoned generation became current", count, err)
	}
}

func TestLocalKnownDomainsPreviewImportAndSnapshot(t *testing.T) {
	s, project, _ := localFixture(t)
	ctx := context.Background()
	domains := []string{"api.first.test", "api.second.test", "api.first.test", "outside.test"}
	p, err := s.PreviewKnownDomains(ctx, project, 0, domains)
	if err != nil || p.Accepted != 2 || p.Rows[2].Status != "duplicate" || p.Rows[3].Status != "unmatched" {
		t.Fatal(p, err)
	}
	var actor int64
	if err := s.ReadRow(ctx, "SELECT id FROM users WHERE username='admin'").Scan(&actor); err != nil {
		t.Fatal(err)
	}
	ids, err := s.ImportKnownDomains(ctx, project, 0, actor, domains, "import note", p.Token)
	if err != nil || len(ids) != 2 {
		t.Fatal(ids, err)
	}
	if _, err := s.ImportKnownDomains(ctx, project, 0, actor, domains, "changed", p.Token); !errors.Is(err, ErrKnownPreviewChanged) {
		t.Fatal("stale preview accepted", err)
	}
	scan, err := s.StartKnownDomainScan(ctx, project, ids)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE known_domains SET enabled=0,note='edited'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for {
		j, err := s.Claim(ctx, "targeted")
		if err != nil {
			t.Fatal(err)
		}
		if j == nil {
			break
		}
		if !j.Targeted || len(j.KnownDomains) != 1 || j.KnownDomains[0].Name != "api."+j.Root || j.KnownDomains[0].Note != "import note" {
			t.Fatal("mutable or cross-root snapshot", j)
		}
		if err := s.Finish(ctx, *j, core.Result{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.ReadRow(ctx, "SELECT count(*) FROM baselines WHERE scan_id=$1", scan).Scan(&count); err != nil || count != 0 {
		t.Fatal("targeted baseline", count, err)
	}
}
