package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
	"golang.org/x/crypto/bcrypt"
)

func TestAPIAuthenticationProjectWorkflowAndRoles(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	h, _ := bcrypt.GenerateFromPassword([]byte("integration-password"), bcrypt.MinCost)
	if _, err := testutil.Exec(ctx, db, "INSERT INTO users(username,password_hash,role,created_at) VALUES('admin',$1,'admin',1),('member',$1,'member',1)", string(h)); err != nil {
		t.Fatal(err)
	}
	db.AddDictionary(ctx, "test", []byte("www\napi\n"), "fixture")
	s := &Server{Store: db, WebDir: t.TempDir(), DataDir: t.TempDir()}
	handler := s.Handler()
	call := func(method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-EASM-Request", "1")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/projects", nil, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	login := func(name string) *http.Cookie {
		w := call("POST", "/api/login", map[string]string{"username": name, "password": "integration-password"}, nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}
	admin := login("admin")
	member := login("member")
	for _, method := range []string{"GET", "PUT"} {
		if w := call(method, "/api/cdn-config", core.DefaultCloudConfig(), member); w.Code != 403 {
			t.Fatal("member accessed CDN settings", w.Code)
		}
		if w := call(method, "/api/cdn-config", core.DefaultCloudConfig(), nil); w.Code != 401 {
			t.Fatal("anonymous accessed CDN settings", w.Code)
		}
	}
	cdn := core.DefaultCloudConfig()
	cdn.CNAMESuffixes = []string{"*.CDN.Example.NET."}
	cdn.IPRanges = []string{"203.0.113.7/24"}
	if w := call("PUT", "/api/cdn-config", cdn, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, body := range []any{
		map[string]any{"cname_suffixes": []string{"example.net"}},
		map[string]any{"cname_suffixes": []string{"https://example.net"}, "skip_shared_ports": true, "exclude_cdn_ports": true, "skip_cdn_services": true},
		map[string]any{"ip_ranges": []string{"1.1.1.1:443"}, "skip_shared_ports": true, "exclude_cdn_ports": true, "skip_cdn_services": true},
		map[string]any{"skip_shared_ports": true, "exclude_cdn_ports": true, "skip_cdn_services": true, "unexpected": 1},
	} {
		if w := call("PUT", "/api/cdn-config", body, admin); w.Code != 400 {
			t.Fatal("invalid CDN config accepted", w.Code, w.Body.String())
		}
	}
	cdnRead := call("GET", "/api/cdn-config", nil, admin)
	if cdnRead.Code != 200 || !strings.Contains(cdnRead.Body.String(), `"cdn.example.net"`) || !strings.Contains(cdnRead.Body.String(), `"203.0.113.0/24"`) {
		t.Fatal("CDN settings not normalized/persisted", cdnRead.Body.String())
	}
	cloud := core.DefaultCloudConfig()
	cloud.EntryRules[0].WebPorts = []int{8443, 443}
	cloud.EntryRules[0].WebPaths = []string{"/health"}
	if w := call("PUT", "/api/cdn-config", cloud, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	cloud.EntryRules[0].PortScan = "invalid"
	if w := call("PUT", "/api/cdn-config", cloud, admin); w.Code != 400 {
		t.Fatal("invalid entry policy accepted", w.Code)
	}
	var configResponse struct {
		Config core.CDNConfig `json:"config"`
	}
	if err := json.Unmarshal(call("GET", "/api/cdn-config", nil, admin).Body.Bytes(), &configResponse); err != nil {
		t.Fatal(err)
	}
	if configResponse.Config.EntryRules[0].WebPorts[0] != 443 || configResponse.Config.EntryRules[0].PortScan != "skip" {
		t.Fatal("bad update changed stored policy", configResponse)
	}
	cloud.EntryRules = []core.EntryRule{}
	if w := call("PUT", "/api/cdn-config", cloud, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := json.Unmarshal(call("GET", "/api/cdn-config", nil, admin).Body.Bytes(), &configResponse); err != nil {
		t.Fatal(err)
	}
	if len(configResponse.Config.EntryRules) != 0 {
		t.Fatal("explicit empty rules did not persist")
	}
	for _, method := range []string{"GET", "PUT"} {
		if w := call(method, "/api/execution-resources", core.DefaultExecutionResources(), member); w.Code != 403 {
			t.Fatal("member accessed execution settings", w.Code)
		}
		if w := call(method, "/api/execution-resources", core.DefaultExecutionResources(), nil); w.Code != 401 {
			t.Fatal("anonymous accessed execution settings", w.Code)
		}
	}
	resources := core.ExecutionResources{Workers: 2, NmapProcesses: 3, TLSProcesses: 5, ScreenshotProcesses: 2}
	resources.StageConcurrency = core.DefaultStageConcurrency(2)
	resources.StageConcurrency.Bruteforce = 1
	resources.StageConcurrency.Risk = 1
	if w := call("PUT", "/api/execution-resources", resources, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	incompleteStages := map[string]int{"passive": 2, "bruteforce": 1, "dns": 2, "ports": 2, "services": 2, "web": 2, "tls": 2}
	incompleteResources := map[string]any{"workers": 2, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2, "stage_concurrency": incompleteStages}
	if w := call("PUT", "/api/execution-resources", incompleteResources, admin); w.Code != 400 {
		t.Fatal("missing risk quota accepted", w.Code, w.Body.String())
	}
	for _, invalidRisk := range []int{0, -1, 17} {
		incompleteStages["risk"] = invalidRisk
		if w := call("PUT", "/api/execution-resources", incompleteResources, admin); w.Code != 400 {
			t.Fatal("explicit invalid risk cap accepted", w.Code)
		}
	}
	for _, invalid := range []any{
		map[string]any{"workers": 2, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2},
		map[string]any{"workers": 2, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2, "stage_concurrency": map[string]int{"dns": 1}},
		map[string]any{"workers": 2, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2, "stage_concurrency": core.StageConcurrency{}},
		core.ExecutionResources{},
		core.ExecutionResources{Workers: 17, NmapProcesses: 3, TLSProcesses: 5, ScreenshotProcesses: 2},
		core.ExecutionResources{Workers: 2, NmapProcesses: 33, TLSProcesses: 5, ScreenshotProcesses: 2},
		core.ExecutionResources{Workers: 2, NmapProcesses: 3, TLSProcesses: 65, ScreenshotProcesses: 2},
		core.ExecutionResources{Workers: 2, NmapProcesses: 3, TLSProcesses: 5, ScreenshotProcesses: 9},
		map[string]any{"workers": 1.5, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2},
		map[string]any{"workers": 2, "nmap_processes": 3, "tls_processes": 5, "screenshot_processes": 2, "unexpected": true},
	} {
		if w := call("PUT", "/api/execution-resources", invalid, admin); w.Code != 400 {
			t.Fatal("invalid resources accepted", invalid, w.Code)
		}
	}
	if err := db.ReportWorkerResources(ctx, "fixture-worker", resources, "running"); err != nil {
		t.Fatal(err)
	}
	wResources := call("GET", "/api/execution-resources", nil, admin)
	var result struct {
		Config     core.ExecutionResources `json:"config"`
		Configured bool                    `json:"configured"`
		Workers    []struct {
			Online bool `json:"online"`
		} `json:"workers"`
	}
	if err := json.Unmarshal(wResources.Body.Bytes(), &result); err != nil || wResources.Code != 200 || result.Config != resources || !result.Configured || len(result.Workers) != 1 || !result.Workers[0].Online {
		t.Fatal("saved resources/status lost", wResources.Body.String(), err)
	}
	if _, err := testutil.Exec(ctx, db, `UPDATE worker_resources SET last_seen=(unixepoch()-60)*1000000`); err != nil {
		t.Fatal(err)
	}
	wResources = call("GET", "/api/execution-resources", nil, admin)
	if err := json.Unmarshal(wResources.Body.Bytes(), &result); err != nil || result.Workers[0].Online {
		t.Fatal("stale Worker marked online", wResources.Body.String())
	}
	if w := call("PUT", "/api/source-config", core.SourceConfig{Sources: []string{"crtsh"}}, member); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("PUT", "/api/source-config", core.SourceConfig{Resolvers: []string{"invalid:53"}}, admin); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call("PUT", "/api/source-config", core.SourceConfig{Sources: []string{"crtsh"}, Resolvers: []string{"1.1.1.1"}}, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("GET", "/api/users", nil, member); w.Code != 403 {
		t.Fatal("member can read users", w.Code)
	}
	if w := call("POST", "/api/dictionaries", map[string]string{"name": "x", "content": "www"}, member); w.Code != 403 {
		t.Fatal(w.Code)
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	w := call("POST", "/api/projects", map[string]any{"name": "Example", "policy": p}, admin)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var created map[string]int64
	json.Unmarshal(w.Body.Bytes(), &created)
	pid := created["id"]
	rootPath := "/api/projects/" + strings.TrimSpace(string(core.JSON(pid))) + "/roots"
	w = call("POST", rootPath, map[string]any{"domains": []string{"Example.COM.", "example.com"}}, admin)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if testutil.Count(t, db, "SELECT count(*) FROM roots") != 1 {
		t.Fatal("roots not normalized")
	}
	w = call("POST", rootPath, map[string]any{"domains": []string{"ok.example.com", "https://invalid.example.com"}}, admin)
	if w.Code != 400 || testutil.Count(t, db, "SELECT count(*) FROM roots") != 1 {
		t.Fatal("root import is not atomic")
	}
	p.AllowPrivate = true
	w = call("POST", "/api/projects", map[string]any{"name": "Private", "policy": p}, member)
	if w.Code != 403 {
		t.Fatal("member enabled private scans", w.Code)
	}
	for _, path := range []string{"/api/projects", "/api/assets", "/api/events?timezone=Asia%2FShanghai&date=2026-12-02", "/api/summary", "/api/scans", "/api/system", "/api/dictionaries"} {
		w = call("GET", path, nil, admin)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	w = call("GET", "/api/events?timezone=invalid", nil, admin)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	if _, e := db.StartScan(ctx, pid, "api-fixture"); e != nil {
		t.Fatal(e)
	}
	j, e := db.Claim(ctx, "api-fixture")
	if e != nil || j == nil {
		t.Fatal(j, e)
	}
	if e = db.Finish(ctx, *j, core.Result{Records: []core.Record{{Kind: "domain", Key: "www.example.com", Source: "fixture"}}}, nil); e != nil {
		t.Fatal(e)
	}
	var assetID int64
	if e = db.ReadRow(ctx, "SELECT id FROM assets LIMIT 1").Scan(&assetID); e != nil {
		t.Fatal(e)
	}
	assetPath := "/api/assets/" + string(core.JSON(assetID))
	if w = call("GET", assetPath, nil, member); w.Code != 200 || !strings.Contains(w.Body.String(), "fixture") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call("PUT", assetPath+"/inactive", map[string]string{"reason": "confirmed retired by inventory review"}, member); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE inactive") != 1 {
		t.Fatal("inactive state not saved")
	}
	for _, path := range []string{"/api/assets?export=csv", "/api/events?export=csv&category=initial"} {
		w = call("GET", path, nil, admin)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Body.String(), "www.example.com") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/api/logout", nil)
	r.AddCookie(admin)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("missing CSRF header accepted")
	}
	r = httptest.NewRequest("POST", "/api/logout", nil)
	r.AddCookie(admin)
	r.Header.Set("X-EASM-Request", "1")
	r.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	w = call("POST", "/api/logout", nil, admin)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if call("GET", "/api/me", nil, admin).Code != 401 {
		t.Fatal("logged-out token still valid")
	}
}
