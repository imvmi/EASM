package store_test

import (
	"context"
	"errors"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestDAGBarriersRetryAndDeferredRelations(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	finish := func(j *core.Job, r core.Result, err error) {
		t.Helper()
		if e := s.Finish(ctx, *j, r, err); e != nil {
			t.Fatal(e)
		}
	}
	blocked := func() {
		t.Helper()
		if j, e := s.Claim(ctx, "blocked"); e != nil || j != nil {
			t.Fatalf("dependency barrier: %v %+v", e, j)
		}
	}
	passive, brute := mustClaim(t, s), mustClaim(t, s)
	if passive.Stage != "passive" || brute.Stage != "bruteforce" {
		t.Fatal("discovery not parallel")
	}
	blocked()
	finish(passive, result("example.com"), nil)
	blocked()
	finish(brute, core.Result{}, nil)
	dns := mustClaim(t, s)
	if dns.Stage != "dns" {
		t.Fatal(dns)
	}
	blocked()
	finish(dns, core.Result{Records: []core.Record{{Kind: "dns", Key: "example.com", Source: "fixture"}}}, nil)
	ports := mustClaim(t, s)
	if ports.Stage != "ports" {
		t.Fatal(ports)
	}
	blocked()
	finish(ports, core.Result{Records: []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Source: "fixture"}}}, nil)
	services, web, tls := mustClaim(t, s), mustClaim(t, s), mustClaim(t, s)
	if services.Stage != "services" || web.Stage != "web" || tls.Stage != "tls" {
		t.Fatal("enrichment not parallel")
	}
	blocked()
	edge := core.Edge{FromKind: "web", FromKey: "https://example.com", ToKind: "certificate", ToKey: "cert", Type: "presents"}
	finish(tls, core.Result{Records: []core.Record{{Kind: "certificate", Key: "cert", Source: "fixture"}}, Edges: []core.Edge{edge}}, nil)
	if n := testutil.Count(t, s, "SELECT count(*) FROM pending_relations"); n != 1 {
		t.Fatal(n)
	}
	// DNS and port feedback progress while first-round Web/Nmap are still busy.
	feedback := mustClaim(t, s)
	if feedback.Stage != "dns-feedback" {
		t.Fatal(feedback)
	}
	blocked()
	finish(feedback, core.Result{Records: []core.Record{{Kind: "dns", Key: "cert.example.com", Source: "fixture"}}}, nil)
	feedback = mustClaim(t, s)
	if feedback.Stage != "ports-feedback" {
		t.Fatal(feedback)
	}
	finish(feedback, core.Result{Records: []core.Record{{Kind: "endpoint", Key: "1.1.1.1:443", Source: "fixture"}}}, nil)
	// Feedback has already committed; first-round siblings must keep their
	// original inputs instead of seeing the concurrently expanding snapshot.
	webInputs, e := s.Inputs(ctx, *web, "dns")
	if e != nil {
		t.Fatal(e)
	}
	if len(webInputs) != 1 || webInputs[0].Key != "example.com" {
		t.Fatal("feedback leaked into first-round Web inputs", webInputs)
	}
	serviceInputs, e := s.Inputs(ctx, *services, "endpoint")
	if e != nil {
		t.Fatal(e)
	}
	if len(serviceInputs) != 1 || serviceInputs[0].Key != "8.8.8.8:443" {
		t.Fatal("feedback leaked into first-round service inputs", serviceInputs)
	}
	tlsFeedback := mustClaim(t, s)
	if tlsFeedback.Stage != "tls-feedback" {
		t.Fatal("feedback used unfinished first round", tlsFeedback)
	}
	blocked()
	finish(tlsFeedback, core.Result{}, nil)
	finish(web, core.Result{Records: []core.Record{{Kind: "web", Key: "https://example.com", Source: "fixture"}}}, nil)
	if n := testutil.Count(t, s, "SELECT count(*) FROM relations WHERE type='presents'"); n != 1 {
		t.Fatal("TLS-first link missing", n)
	}
	webFeedback := mustClaim(t, s)
	if webFeedback.Stage != "web-feedback" {
		t.Fatal(webFeedback)
	}
	finish(webFeedback, core.Result{}, nil)
	blocked()
	services.Policy.Retries = 0
	finish(services, core.Result{}, errors.New("service failure"))
	serviceFeedback := mustClaim(t, s)
	if serviceFeedback.Stage != "services-feedback" {
		t.Fatal(serviceFeedback)
	}
	finish(serviceFeedback, core.Result{}, nil)
	if e = s.Reconcile(ctx); e != nil {
		t.Fatal(e)
	}
	if e = s.Retry(ctx, scan); e != nil {
		t.Fatal(e)
	}
	// Only services and descendants rerun, not its successful Web/TLS siblings.
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='pending'", scan); n != 2 {
		t.Fatalf("unexpected retry closure: %d", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE id=ANY($1) AND status='succeeded'", []int64{web.ID, tls.ID}); n != 2 {
		t.Fatal("successful siblings reset")
	}
	fresh := mustClaim(t, s)
	if fresh.ID != services.ID || fresh.Generation <= services.Generation {
		t.Fatal(fresh)
	}
}

func TestInputsAndCompletionsExcludeStaleGenerations(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	old := mustClaim(t, s)
	old.Policy.Retries = 0
	r := result("stale.example.com")
	r.Completed = []core.Probe{{Kind: "passive", Key: "stale"}}
	if e = s.Finish(ctx, *old, r, errors.New("failure")); e != nil {
		t.Fatal(e)
	}
	completeRest(t, s)
	if e = s.Retry(ctx, scan); e != nil {
		t.Fatal(e)
	}
	fresh := mustClaim(t, s)
	r = result("fresh.example.com")
	r.Completed = []core.Probe{{Kind: "passive", Key: "fresh"}}
	if e = s.Finish(ctx, *fresh, r, nil); e != nil {
		t.Fatal(e)
	}
	dns := mustClaim(t, s)
	inputs, e := s.Inputs(ctx, *dns, "domain")
	if e != nil {
		t.Fatal(e)
	}
	if len(inputs) != 1 || inputs[0].Key != "fresh.example.com" {
		t.Fatalf("stale input reused: %+v", inputs)
	}
	keys, e := s.CompletedProbes(ctx, core.Job{ScanID: scan, RootID: fresh.RootID, Stage: "passive-feedback"})
	if e != nil {
		t.Fatal(e)
	}
	if len(keys) != 1 || !keys["fresh"] {
		t.Fatal("stale completion reused", keys)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM observations WHERE job_id=$1", old.ID); n != 2 {
		t.Fatal("historical observations lost")
	}
}

func TestLegacyScansStayLinear(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(ctx, "DELETE FROM job_dependencies"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(ctx, "UPDATE scans SET execution_version=1 WHERE id=$1", scan); e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	if j.ExecutionVersion != 1 {
		t.Fatal(j)
	}
	if next, e := s.Claim(ctx, "other"); e != nil || next != nil {
		t.Fatal("legacy stage was parallelized", next, e)
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	if j = mustClaim(t, s); j.Stage != "bruteforce" {
		t.Fatal(j)
	}
}

func TestMigrationPreservesLegacyEvidenceAndJobs(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	if e = s.Finish(ctx, *j, result("example.com"), nil); e != nil {
		t.Fatal(e)
	}
	// Recreate the original schema shape in this isolated test schema.
	for _, query := range []string{
		"DROP TABLE job_dependencies, probe_completions, pending_relations",
		"ALTER TABLE scans DROP COLUMN execution_version",
		"ALTER TABLE observations DROP COLUMN generation",
		"ALTER TABLE projects DROP COLUMN last_dispatched_at",
		"ALTER TABLE roots DROP COLUMN last_dispatched_at",
		"DELETE FROM schema_version WHERE version=2",
	} {
		if _, e = s.DB.Exec(ctx, query); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 2; i++ {
		if e = s.Migrate(ctx); e != nil {
			t.Fatal(e)
		}
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scans WHERE id=$1 AND execution_version=1", scan); n != 1 {
		t.Fatal("legacy execution graph changed")
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='pending'", scan); n != 11 {
		t.Fatal("legacy tasks changed")
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM observations WHERE job_id=$1 AND generation=$2", j.ID, j.Generation); n != 1 {
		t.Fatal("legacy evidence was not backfilled")
	}
	next := mustClaim(t, s)
	if next.Stage != "bruteforce" {
		t.Fatal(next)
	}
	if more, e := s.Claim(ctx, "other"); more != nil || e != nil {
		t.Fatal("migrated legacy scan ran parallel stages", more, e)
	}
}

func TestConcurrentDiscoveryFinishMergesInputs(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, e := s.StartScan(ctx, pid, "test"); e != nil {
		t.Fatal(e)
	}
	a, b := mustClaim(t, s), mustClaim(t, s)
	ready := make(chan struct{})
	done := make(chan error, 2)
	go func() { <-ready; done <- s.Finish(ctx, *a, result("shared.example.com", "passive.example.com"), nil) }()
	go func() { <-ready; done <- s.Finish(ctx, *b, result("shared.example.com", "brute.example.com"), nil) }()
	close(ready)
	for i := 0; i < 2; i++ {
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	dns := mustClaim(t, s)
	if dns.Stage != "dns" {
		t.Fatal(dns)
	}
	records, e := s.Inputs(ctx, *dns, "domain")
	if e != nil {
		t.Fatal(e)
	}
	if len(records) != 3 {
		t.Fatalf("concurrent inputs not merged: %+v", records)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events"); n != 3 {
		t.Fatal("concurrent duplicate discovery events", n)
	}
}

func TestPersistedBroadFeedbackBarrierIsNotRewritten(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	// Simulate the preceding version's stored broad feedback barrier.
	if _, e = s.DB.Exec(ctx, `INSERT INTO job_dependencies(job_id,depends_on)
 SELECT f.id,p.id FROM jobs f JOIN jobs p ON p.scan_id=f.scan_id AND p.root_id=f.root_id
 WHERE f.scan_id=$1 AND f.stage='dns-feedback' AND p.stage IN ('services','web')`, scan); e != nil {
		t.Fatal(e)
	}
	if e = s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 4; i++ {
		j := mustClaim(t, s)
		if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
	}
	services, web, tls := mustClaim(t, s), mustClaim(t, s), mustClaim(t, s)
	if services.Stage != "services" || web.Stage != "web" || tls.Stage != "tls" {
		t.Fatal("unexpected enrichment claims")
	}
	if e = s.Finish(ctx, *tls, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	if j, e := s.Claim(ctx, "check-old-graph"); e != nil || j != nil {
		t.Fatal("persisted barrier replaced by current graph", j, e)
	}
}
