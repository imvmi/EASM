package store_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/store"
	"easm/internal/testutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestBatchIngestPreservesChangesSourcesAndRetry(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	start := func() *core.Job {
		t.Helper()
		if _, e := s.StartScan(ctx, pid, "test"); e != nil {
			t.Fatal(e)
		}
		return mustClaim(t, s)
	}
	service := func(version int, source string) core.Record {
		return core.Record{Kind: "service", Key: "8.8.8.8:443", Source: source, Data: map[string]any{"version": version}}
	}
	j := start()
	seed := core.Result{Records: []core.Record{service(0, "seed"), {Kind: "domain", Key: "example.com", Source: "seed"}, {Kind: "ip", Key: "8.8.8.8", Source: "seed"}, {Kind: "candidate", Key: "outside.test", Source: "seed"}, {Kind: "certificate", Key: "old-cert", Source: "seed"}}}
	if e := s.Finish(ctx, *j, seed, nil); e != nil {
		t.Fatal(e)
	}
	completeRest(t, s)
	if _, e := s.DB.Exec(ctx, "UPDATE assets SET inactive=true WHERE kind='service'"); e != nil {
		t.Fatal(e)
	}
	j = start()
	r := core.Result{Records: []core.Record{service(1, "A"), service(2, "B"), service(2, "A"), service(1, "A"), service(2, "B")}}
	for _, kind := range []string{"domain", "ip", "candidate"} {
		key := map[string]string{"domain": "example.com", "ip": "8.8.8.8", "candidate": "outside.test"}[kind]
		r.Records = append(r.Records, core.Record{Kind: kind, Key: key, Source: "changed-provider", Data: map[string]any{"provider": "different"}})
	}
	r.Records = append(r.Records, core.Record{Kind: "certificate", Key: "new-cert", Source: "fixture"})
	for i := 0; i < 1100; i++ {
		r.Records = append(r.Records, core.Record{Kind: "domain", Key: fmt.Sprintf("host-%d.example.com", i), Source: "fixture"})
	}
	// The same asset occurs beyond multiple SQL batch boundaries.
	r.Records = append(r.Records, service(3, "B"), service(3, "B"), service(2, "A"))
	if e := s.Finish(ctx, *j, r, fmt.Errorf("one source failed")); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets WHERE kind='service' AND data->>'version'='2' AND NOT inactive"); n != 1 {
		t.Fatal("final state lost")
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM observations o JOIN assets a ON a.id=o.asset_id WHERE o.job_id=$1 AND a.kind='service' AND ((o.source='A' AND o.data->>'version'='2') OR (o.source='B' AND o.data->>'version'='3'))", j.ID); n != 2 {
		t.Fatal("source observations merged incorrectly")
	}
	checks := []struct{ category, before, after string }{{"reappeared", "0", "1"}, {"changed", "1", "2"}, {"changed", "2", "1"}, {"changed", "2", "3"}}
	for _, check := range checks {
		if n := testutil.Count(t, s, `SELECT count(*) FROM events e JOIN assets a ON a.id=e.asset_id WHERE e.job_id=$1 AND a.kind='service'
 AND e.category=$2 AND e.before_data->>'version'=$3 AND e.after_data->>'version'=$4`, j.ID, check.category, check.before, check.after); n != 1 {
			t.Fatalf("transition lost or duplicated: %+v count=%d", check, n)
		}
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events e JOIN assets a ON a.id=e.asset_id WHERE e.job_id=$1 AND a.kind='certificate' AND category='changed' AND before_data IS NULL", j.ID); n != 1 {
		t.Fatal("certificate baseline semantics changed")
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events e JOIN assets a ON a.id=e.asset_id WHERE e.job_id=$1 AND a.kind IN ('domain','ip','candidate') AND category='changed'", j.ID); n != 0 {
		t.Fatal("provider changes created false asset changes")
	}
	before := testutil.Count(t, s, "SELECT count(*) FROM events WHERE job_id=$1", j.ID)
	if _, e := s.DB.Exec(ctx, "UPDATE jobs SET available_at=now() WHERE id=$1", j.ID); e != nil {
		t.Fatal(e)
	}
	fresh := mustClaim(t, s)
	if fresh.ID != j.ID || fresh.Generation <= j.Generation {
		t.Fatal("unexpected retry", fresh)
	}
	if e := s.Finish(ctx, *fresh, r, nil); e != nil {
		t.Fatal(e)
	}
	if after := testutil.Count(t, s, "SELECT count(*) FROM events WHERE job_id=$1", j.ID); after != before {
		t.Fatalf("replay duplicated transitions: %d -> %d", before, after)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM observations WHERE job_id=$1 AND generation<>$2", j.ID, fresh.Generation); n != 0 {
		t.Fatal("observations not refreshed to current generation")
	}
}

func TestBatchIngestRollsBackEarlierChunksOnLateFailure(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, e := s.StartScan(ctx, pid, "test"); e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	r := core.Result{Records: []core.Record{{Kind: "ip", Key: "8.8.8.8", Source: "fixture"}}, Completed: []core.Probe{{Kind: "passive", Key: "done"}}}
	for i := 0; i < 650; i++ {
		host := fmt.Sprintf("host-%d.example.com", i)
		r.Records = append(r.Records, core.Record{Kind: "domain", Key: host, Source: "fixture"})
		r.Edges = append(r.Edges, core.Edge{FromKind: "domain", FromKey: host, ToKind: "ip", ToKey: "8.8.8.8", Type: "resolves_to"})
	}
	r.Edges = append(r.Edges, r.Edges...)
	r.Edges = append(r.Edges, core.Edge{FromKind: "domain", FromKey: "host-0.example.com", ToKind: "ip", ToKey: "8.8.8.8", Type: "reject"})
	if _, e := s.DB.Exec(ctx, `CREATE FUNCTION reject_test_edge() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'intentional late batch failure'; END $$;
 CREATE TRIGGER reject_test_edge BEFORE INSERT ON pending_relations FOR EACH ROW WHEN (NEW.type='reject') EXECUTE FUNCTION reject_test_edge()`); e != nil {
		t.Fatal(e)
	}
	if e := s.Finish(ctx, *j, r, nil); e == nil {
		t.Fatal("late SQL failure accepted")
	}
	for _, table := range []string{"assets", "observations", "events", "relations", "pending_relations", "probe_completions", "baselines"} {
		if n := testutil.Count(t, s, "SELECT count(*) FROM "+table); n != 0 {
			t.Fatalf("partial commit in %s: %d", table, n)
		}
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE id=$1 AND status='running' AND generation=$2", j.ID, j.Generation); n != 1 {
		t.Fatal("failed ingest changed job state")
	}
	if _, e := s.DB.Exec(ctx, "DROP TRIGGER reject_test_edge ON pending_relations"); e != nil {
		t.Fatal(e)
	}
	if e := s.Finish(ctx, *j, r, nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets"); n != 651 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM relations"); n != 651 {
		t.Fatal("duplicate edges were not coalesced", n)
	}
}

type queryCounter struct{ calls atomic.Int64 }

func (c *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.calls.Add(1)
	return ctx
}
func (c *queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestLargeIngestUsesBoundedSQLBatches(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	counter := &queryCounter{}
	cfg := s.DB.Config()
	cfg.ConnConfig.Tracer = counter
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(pool.Close)
	bulk := &store.Store{DB: pool}
	if e = pool.Ping(ctx); e != nil {
		t.Fatal(e)
	}
	r := core.Result{}
	for i := 0; i < 6000; i++ {
		host, ip := fmt.Sprintf("host-%d.example.com", i), fmt.Sprintf("192.0.%d.%d", i/256, i%256)
		r.Records = append(r.Records, core.Record{Kind: "domain", Key: host, Source: "fixture"}, core.Record{Kind: "ip", Key: ip, Source: "fixture"})
		r.Edges = append(r.Edges, core.Edge{FromKind: "domain", FromKey: host, ToKind: "ip", ToKey: ip, Type: "resolves_to"})
	}
	for attempt := 0; attempt < 2; attempt++ {
		if _, e = bulk.StartScan(ctx, pid, "test"); e != nil {
			t.Fatal(e)
		}
		j := mustClaim(t, bulk)
		counter.calls.Store(0)
		started := time.Now()
		if e = bulk.Finish(ctx, *j, r, nil); e != nil {
			t.Fatal(e)
		}
		elapsed, calls := time.Since(started), counter.calls.Load()
		// A row-at-a-time implementation makes tens of thousands of calls.
		// Leave room for fixed bookkeeping and driver setup queries.
		if calls >= 250 {
			t.Fatalf("SQL round trips scale with records: %d", calls)
		}
		t.Logf("pass %d: 12000 records + 6000 edges, %d SQL calls, finish=%s", attempt+1, calls, elapsed)
		if n := testutil.Count(t, s, "SELECT count(*) FROM assets"); n != 12000 {
			t.Fatal("missing or duplicate assets", n)
		}
		if n := testutil.Count(t, s, "SELECT count(*) FROM observations WHERE job_id=$1", j.ID); n != 12000 {
			t.Fatal("missing observations", n)
		}
		if n := testutil.Count(t, s, "SELECT count(*) FROM events"); n != 12000 {
			t.Fatal("unexpected changes on identical replay", n)
		}
		if n := testutil.Count(t, s, "SELECT count(*) FROM relations"); n != 6000 {
			t.Fatal("missing or duplicate relationships", n)
		}
		completeRest(t, bulk)
	}
}
