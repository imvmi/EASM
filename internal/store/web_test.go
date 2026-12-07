package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestFinishRejectsCachedProtocolMismatchAssets(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, err := s.StartScan(ctx, pid, "test"); err != nil {
		t.Fatal(err)
	}
	j, err := s.Claim(ctx, "web-fixture")
	if err != nil || j == nil {
		t.Fatal(j, err)
	}
	const bad = "http://example.com:443"
	r := core.Result{Records: []core.Record{
		{Kind: "domain", Key: "example.com"},
		{Kind: "web", Key: bad, Data: map[string]any{"backends": []map[string]any{{"ip": "8.8.8.8", "status_code": 400, "title": "400 The plain HTTP request was sent to HTTPS port"}}}},
		{Kind: "web", Key: "https://example.com", Data: map[string]any{"backends": []map[string]any{{"ip": "8.8.8.8", "status_code": 403, "title": "Forbidden"}}}},
	}, Edges: []core.Edge{{FromKind: "domain", FromKey: "example.com", ToKind: "web", ToKey: bad, Type: "serves"}}, Completed: []core.Probe{{Kind: "web", Key: "completed"}}}
	var cached core.Result
	if err = json.Unmarshal(core.JSON(r), &cached); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(ctx, *j, cached, nil); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets WHERE kind='web'"); n != 1 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets WHERE key=$1", bad); n != 0 {
		t.Fatal("cached invalid asset ingested", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM pending_relations WHERE to_key=$1", bad); n != 0 {
		t.Fatal("invalid pending relation retained", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM probe_completions WHERE job_id=$1", j.ID); n != 1 {
		t.Fatal("completion lost", n)
	}
}
