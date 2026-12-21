package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestRiskInventoryEvidenceAndIndependentReview(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, db)
	scan, err := db.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	var job, asset, uid int64
	if err = db.ReadRow(ctx, "SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 AND stage='risk'", scan, root).Scan(&job); err != nil {
		t.Fatal(err)
	}
	data := core.JSON(map[string]any{"host": "example.com", "risk_type": "dangling_cname", "status": "open", "takeover": "unconfirmed"})
	if err = testutil.QueryRow(ctx, db, "INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,'risk','example.com|dangling_cname',$2,'test',1,1) RETURNING id", pid, data).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	if _, err = testutil.Exec(ctx, db, "INSERT INTO observations(asset_id,job_id,root_id,source,data,observed_at) VALUES($1,$2,$3,'dns-entry-check',$4,1)", asset, job, root, data); err != nil {
		t.Fatal(err)
	}
	if err = testutil.QueryRow(ctx, db, "INSERT INTO users(username,password_hash,role,created_at) VALUES('risk-reviewer','unused','member',1) RETURNING id").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	if _, err = testutil.Exec(ctx, db, "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)", core.Hash([]byte("risk-session")), uid); err != nil {
		t.Fatal(err)
	}
	app := (&Server{Store: db, WebDir: t.TempDir()}).Handler()
	request := func(method, path string, body any, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.Header.Set("X-EASM-Request", "1")
		if auth {
			r.AddCookie(&http.Cookie{Name: "easm_session", Value: "risk-session"})
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	path := fmt.Sprintf("/api/assets/%d/risk-review", asset)
	for _, method := range []string{"GET", "PUT"} {
		if w := request(method, path, nil, false); w.Code != 401 {
			t.Fatal(w.Code)
		}
	}
	if w := request("PUT", path, map[string]string{"status": "takeover_confirmed", "note": "invalid state"}, true); w.Code != 400 {
		t.Fatal(w.Code)
	}
	for _, status := range []string{"confirmed", "false_positive", "fixed", "pending"} {
		if w := request("PUT", path, map[string]string{"status": status, "note": "analyst checked DNS evidence"}, true); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM risk_review_history WHERE asset_id=$1", asset); n != 4 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM assets WHERE id=$1 AND data->>'status'='open' AND data->>'takeover'='unconfirmed'", asset); n != 1 {
		t.Fatal("human review overwrote automatic conclusion")
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM asset_reviews"); n != 0 {
		t.Fatal("risk review confused with ownership")
	}
	w := request("GET", fmt.Sprintf("/api/roots/%d/inventory?kind=risk&sort=status", root), nil, true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var listing map[string]any
	if err = json.Unmarshal(w.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if listing["total"] != float64(1) {
		t.Fatal(listing)
	}
	for status, want := range map[string]float64{"open": 1, "clear": 0, "inconclusive": 0} {
		w = request("GET", fmt.Sprintf("/api/roots/%d/inventory?kind=risk&risk_status=%s&risk_review=pending&sort=disposition", root, status), nil, true)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		json.Unmarshal(w.Body.Bytes(), &listing)
		if listing["total"] != want {
			t.Fatal("risk filter", listing)
		}
	}
	w = request("GET", fmt.Sprintf("/api/roots/%d/inventory/%d", root, asset), nil, true)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}
