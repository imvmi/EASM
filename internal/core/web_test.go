package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestHTTPProtocolMismatchRequiresSpecificEvidence(t *testing.T) {
	for _, tc := range []struct {
		url    string
		status int
		title  string
		want   bool
	}{
		{"http://example.com:443", 400, "400 The plain HTTP request was sent to HTTPS port", true},
		{"http://8.8.8.8:8443", 400, " The plain HTTP request\nwas sent to HTTPS port ", true},
		{"https://example.com", 400, "400 The plain HTTP request was sent to HTTPS port", false},
		{"http://example.com:443", 200, "400 The plain HTTP request was sent to HTTPS port", false},
		{"http://example.com:443", 400, "Bad Request", false},
		{"http://example.com:443", 400, "Documentation: The plain HTTP request was sent to HTTPS port", false},
		{"http://example.com:443", 403, "Forbidden", false},
	} {
		if got := HTTPProtocolMismatch(tc.url, tc.status, tc.title); got != tc.want {
			t.Fatalf("%+v: %v", tc, got)
		}
	}
}

func TestFilterWebProtocolMismatchesKeepsValidBackendsAndEvidence(t *testing.T) {
	bad := map[string]any{"ip": "8.8.8.8", "status_code": 400, "title": "400 The plain HTTP request was sent to HTTPS port"}
	good := map[string]any{"ip": "1.1.1.1", "status_code": 400, "title": "Application validation error"}
	r := Result{Records: []Record{
		{Kind: "web", Key: "http://bad.test:443", Data: map[string]any{"backends": []map[string]any{bad}}},
		{Kind: "web", Key: "http://mixed.test:443", Data: map[string]any{"backends": []map[string]any{bad, good}, "screenshots": []map[string]any{{"ip": "8.8.8.8"}, {"ip": "1.1.1.1"}}}},
		{Kind: "web", Key: "https://bad.test", Data: map[string]any{"backends": []map[string]any{good}}},
		{Kind: "ip", Key: "8.8.8.8"},
	}, Edges: []Edge{
		{"domain", "bad.test", "web", "http://bad.test:443", "serves"},
		{"ip", "8.8.8.8", "web", "http://bad.test:443", "hosts_web"},
		{"domain", "mixed.test", "web", "http://mixed.test:443", "serves"},
		{"ip", "8.8.8.8", "web", "http://mixed.test:443", "hosts_web"},
		{"ip", "1.1.1.1", "web", "http://mixed.test:443", "hosts_web"},
	}, Completed: []Probe{{Kind: "web", Key: "finished"}}, Meta: map[string]any{"commands": "raw evidence"}}
	original := string(JSON(r))
	for _, cached := range []bool{false, true} {
		input := r
		if cached {
			if err := json.Unmarshal(JSON(r), &input); err != nil {
				t.Fatal(err)
			}
		}
		got := FilterWebProtocolMismatches(input)
		if len(got.Records) != 3 || len(got.Edges) != 2 || len(got.Completed) != 1 || got.Meta["commands"] != "raw evidence" {
			t.Fatal(got)
		}
		backends, _ := webMaps(got.Records[0].Data["backends"])
		shots, _ := webMaps(got.Records[0].Data["screenshots"])
		if len(backends) != 1 || backends[0]["ip"] != "1.1.1.1" || len(shots) != 1 || shots[0]["ip"] != "1.1.1.1" {
			t.Fatal(got)
		}
		if !reflect.DeepEqual(got, FilterWebProtocolMismatches(got)) {
			t.Fatal("filter not idempotent")
		}
	}
	if original != string(JSON(r)) {
		t.Fatal("cached input mutated")
	}
}
