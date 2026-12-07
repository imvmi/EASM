package store_test

import (
	"context"
	"reflect"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestCDNConfigIsSnapshottedForScanAndRetry(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx := context.Background()
	save := func(c core.CDNConfig) {
		t.Helper()
		if _, err := s.DB.Exec(ctx, `INSERT INTO settings(key,value) VALUES('cdn',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, core.JSON(c)); err != nil {
			t.Fatal(err)
		}
	}
	a := core.DefaultCloudConfig()
	a.CNAMESuffixes = []string{"first.example.net"}
	save(a)
	scan, err := s.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	b := core.DefaultCloudConfig()
	b.EntryRules[0].WebPaths = []string{"/health"}
	b.CNAMESuffixes = []string{"second.example.net"}
	b.SkipSharedPorts = false
	save(b)
	j, err := s.Claim(ctx, "fixture")
	if err != nil || j == nil || !reflect.DeepEqual(j.CDNRules(), a) {
		t.Fatal("new global config changed active scan", j, err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE jobs SET lease_until=now()-interval '1 second' WHERE id=$1`, j.ID); err != nil {
		t.Fatal(err)
	}
	j, err = s.Claim(ctx, "retry")
	if err != nil || j == nil || j.Attempts != 2 || !reflect.DeepEqual(j.CDNRules(), a) {
		t.Fatal("retry lost snapshot", j, err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE scans SET status='succeeded' WHERE id=$1`, scan); err != nil {
		t.Fatal(err)
	}
	_, err = s.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	j, err = s.Claim(ctx, "new")
	if err != nil || j == nil || !reflect.DeepEqual(j.CDNRules(), b) {
		t.Fatal("new scan did not use saved rules", j, err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE scans SET cdn_config=NULL WHERE id=$1`, j.ScanID); err == nil {
		t.Fatal("scan accepted a missing configuration snapshot")
	}
}

func TestCloudSettingsDefaultsAndExplicitDisable(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	c, err := s.CDNConfig(ctx)
	if err != nil || !reflect.DeepEqual(c, core.DefaultCloudConfig()) {
		t.Fatal("fresh settings missing defaults", c, err)
	}
	c.EntryRules = []core.EntryRule{}
	c.CNAMESuffixes = []string{"custom.example.net"}
	c.SkipSharedPorts = false
	if _, err = s.DB.Exec(ctx, `INSERT INTO settings(key,value) VALUES('cdn',$1)`, core.JSON(c)); err != nil {
		t.Fatal(err)
	}
	c, err = s.CDNConfig(ctx)
	if err != nil || len(c.EntryRules) != 0 || c.SkipSharedPorts || c.CNAMESuffixes[0] != "custom.example.net" {
		t.Fatal("disabled rules restored", c, err)
	}
}
