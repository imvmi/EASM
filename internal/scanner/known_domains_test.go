package scanner

import (
	"context"
	"testing"

	"easm/internal/core"
)

func TestKnownDomainTargetedDiscoveryAndFeedback(t *testing.T) {
	ctx := context.Background()
	j := core.Job{Targeted: true, Root: "example.com", Policy: core.DefaultPolicy(), KnownDomains: []core.KnownDomain{{ID: 1, Name: "admin.example.com", Note: "manual", CreatedBy: 2}}}
	// No Store or external executables: targeted discovery must be entirely local.
	x := &execution{j: j, result: core.Result{Meta: map[string]any{}}}
	if e := x.passive(ctx); e != nil {
		t.Fatal(e)
	}
	if e := x.brute(ctx); e != nil {
		t.Fatal(e)
	}
	if len(x.result.Records) != 1 || x.result.Records[0].Key != "admin.example.com" || x.result.Records[0].Source != "manual:known-domain" {
		t.Fatal(x.result)
	}
	x.inputSnapshot = map[string][]core.Record{"domain": {{Kind: "domain", Key: "admin.example.com"}, {Kind: "domain", Key: "cert-discovered.example.com"}}, "dns": {{Kind: "dns", Key: "admin.example.com"}, {Kind: "dns", Key: "other.example.com"}}}
	for _, kind := range []string{"domain", "dns"} {
		records, e := x.inputs(ctx, kind)
		if e != nil || len(records) != 1 || records[0].Key != "admin.example.com" {
			t.Fatal(kind, records, e)
		}
	}
	x.j.Stage = "dns-feedback"
	if records, e := x.inputs(ctx, "domain"); e != nil || len(records) != 1 {
		t.Fatal(records, e)
	}
	x.j.Targeted = false
	if records, e := x.inputs(ctx, "domain"); e != nil || len(records) != 2 {
		t.Fatal(records, e)
	}
	// Source metadata and private-address controls are not changed by import.
	if core.AllowedIP("10.0.0.1", j.Policy) || j.IncludesDomain("other.example.com") {
		t.Fatal("target scope/policy widened")
	}
	x.j.Targeted = true
	x.j.KnownDomains[0].Name = "outside.test"
	if e := x.passive(ctx); e == nil {
		t.Fatal("out-of-root snapshot accepted")
	}
}
