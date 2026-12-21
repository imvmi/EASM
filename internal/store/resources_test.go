package store_test

import (
	"context"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestResourcesRequireCompleteAndPersistStageCaps(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	if _, err := testutil.Exec(ctx, s, `INSERT INTO settings(key,value) VALUES('execution_resources','{"workers":3,"nmap_processes":4,"tls_processes":8,"screenshot_processes":1}')`); err != nil {
		t.Fatal(err)
	}
	c, ok, err := s.ExecutionResources(ctx)
	if err == nil || !ok {
		t.Fatal("incomplete saved configuration accepted", c, err)
	}
	c.StageConcurrency = core.DefaultStageConcurrency(3)
	c.StageConcurrency.Ports = 1
	c.StageConcurrency.DNS = 2
	if err = s.SaveExecutionResources(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := s.InitExecutionResources(ctx, core.DefaultExecutionResources())
	if err != nil || got != c {
		t.Fatal("stage caps overwritten on restart", got, err)
	}
}
