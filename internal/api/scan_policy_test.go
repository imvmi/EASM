package api

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"easm/internal/core"
	"easm/internal/store"
)

func TestScanFreezesCustomPortsAndResolverInheritance(t *testing.T) {
	inventoryBackends(t, func(t *testing.T, s *store.Store) {
		ctx := context.Background()
		for _, override := range []bool{false, true} {
			name := "inherited"
			if override {
				name = "override"
			}
			global := core.SourceConfig{Resolvers: []string{"8.8.8.8:5353"}}
			if err := s.SaveSetting(ctx, "sources", global); err != nil {
				t.Fatal(err)
			}
			p := core.DefaultPolicy()
			p.Schedule = "manual"
			p.Ports = "custom"
			p.CustomPorts = "443,8080-8082"
			want := global.Resolvers
			if override {
				p.Resolvers = []string{"1.1.1.1:5353"}
				want = p.Resolvers
			}
			project, err := s.CreateProject(ctx, name, p)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.AddRoots(ctx, project, []string{"example.test"}); err != nil {
				t.Fatal(err)
			}
			scan, err := s.StartScan(ctx, project, "test")
			if err != nil {
				t.Fatal(err)
			}
			p.CustomPorts = "22"
			p.Resolvers = []string{"9.9.9.9"}
			if err = s.UpdateProject(ctx, project, name+"-changed", p); err != nil {
				t.Fatal(err)
			}
			if err = s.SaveSetting(ctx, "sources", core.SourceConfig{Resolvers: p.Resolvers}); err != nil {
				t.Fatal(err)
			}
			var raw string
			if err = s.ReadRow(ctx, "SELECT policy FROM scans WHERE id=$1", scan).Scan(&raw); err != nil {
				t.Fatal(err)
			}
			var frozen core.Policy
			if err = json.Unmarshal([]byte(raw), &frozen); err != nil {
				t.Fatal(err)
			}
			if frozen.CustomPorts != "443,8080-8082" || !reflect.DeepEqual(frozen.Resolvers, want) {
				t.Fatal("scan policy changed after creation", frozen)
			}
		}
	})
}
