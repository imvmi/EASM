package api

import (
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"easm/internal/core"
	"easm/internal/store"
	"easm/web"
	"golang.org/x/crypto/bcrypt"
)

type Server struct {
	Store           *store.Store
	WebDir, DataDir string
	SecureCookie    bool
	loginMu         sync.Mutex
	attempts        map[string]loginAttempt
}
type loginAttempt struct {
	Count int
	Until time.Time
}
type user struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}
type key int

const userKey key = 1

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, e error) {
	reply(w, status, map[string]string{"error": e.Error()})
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if e := dec.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := dec.Decode(&extra); e != io.EOF {
		return fmt.Errorf("expected one JSON value")
	}
	return nil
}
func id(r *http.Request) int64     { n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64); return n }
func current(r *http.Request) user { u, _ := r.Context().Value(userKey).(user); return u }
func admin(w http.ResponseWriter, r *http.Request) bool {
	if current(r).Role != "admin" {
		fail(w, 403, fmt.Errorf("administrator required"))
		return false
	}
	return true
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if e := s.Store.Ping(ctx); e != nil {
			fail(w, 503, fmt.Errorf("database unavailable"))
			return
		}
		reply(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("GET /api/setup", s.setup)
	mux.HandleFunc("POST /api/setup", s.setup)
	protected := http.NewServeMux()
	protected.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, current(r)) })
	protected.HandleFunc("POST /api/logout", s.logout)
	protected.HandleFunc("GET /api/projects", s.projects)
	protected.HandleFunc("POST /api/projects", s.createProject)
	protected.HandleFunc("PUT /api/projects/{id}", s.updateProject)
	protected.HandleFunc("GET /api/projects/{id}/roots", s.roots)
	protected.HandleFunc("POST /api/projects/{id}/roots", s.addRoots)
	protected.HandleFunc("PUT /api/roots/{id}", s.updateRoot)
	protected.HandleFunc("POST /api/projects/{id}/scans", s.startScan)
	protected.HandleFunc("GET /api/projects/{id}/known-domains", s.knownDomains)
	protected.HandleFunc("POST /api/projects/{id}/known-domains/preview", s.knownDomainImport)
	protected.HandleFunc("POST /api/projects/{id}/known-domains", s.knownDomainImport)
	protected.HandleFunc("PUT /api/projects/{id}/known-domains/{seed}", s.updateKnownDomain)
	protected.HandleFunc("POST /api/projects/{id}/known-domains/scan", s.scanKnownDomains)
	protected.HandleFunc("GET /api/scans", s.scans)
	protected.HandleFunc("GET /api/scans/{id}", s.scanDetail)
	protected.HandleFunc("GET /api/scans/{id}/graph", s.scanGraph)
	protected.HandleFunc("GET /api/scans/{id}/jobs/{job}/evidence", s.jobEvidence)
	protected.HandleFunc("GET /api/scans/{id}/probes/{task}", s.graphProbe)
	protected.HandleFunc("GET /api/scans/{id}/probes/{task}/attempts/{token}", s.graphAttempt)
	protected.HandleFunc("GET /api/scans/{id}/observations/{observation}", s.graphObservation)
	protected.HandleFunc("GET /api/scans/{id}/jobs/{job}/artifacts/{generation}/{file}", s.graphArtifact)
	protected.HandleFunc("POST /api/scans/{id}/cancel", s.cancel)
	protected.HandleFunc("POST /api/scans/{id}/retry", s.retry)
	protected.HandleFunc("GET /api/jobs/{id}/raw/{file}", s.raw)
	protected.HandleFunc("GET /api/assets", s.assets)
	protected.HandleFunc("GET /api/asset-roots", s.assetRoots)
	protected.HandleFunc("GET /api/inventory", s.rootInventory)
	protected.HandleFunc("GET /api/inventory/export", s.exportInventory)
	protected.HandleFunc("PUT /api/inventory/reviews", s.bulkReview)
	protected.HandleFunc("GET /api/inventory/changes", s.rootChanges)
	protected.HandleFunc("GET /api/inventory/{asset}", s.rootInventoryDetail)
	protected.HandleFunc("GET /api/inventory/{asset}/links", s.rootInventoryLinks)
	protected.HandleFunc("GET /api/inventory/{asset}/reviews", s.reviewHistory)
	protected.HandleFunc("GET /api/inventory/{asset}/screenshots/{shot}", s.screenshot)
	protected.HandleFunc("GET /api/roots/{id}/asset-graph", s.assetGraph)
	protected.HandleFunc("GET /api/roots/{id}/inventory", s.rootInventory)
	protected.HandleFunc("GET /api/roots/{id}/inventory/export", s.exportInventory)
	protected.HandleFunc("PUT /api/roots/{id}/reviews", s.bulkReview)
	protected.HandleFunc("GET /api/roots/{id}/inventory/{asset}/reviews", s.reviewHistory)
	protected.HandleFunc("GET /api/roots/{id}/inventory/{asset}/screenshots/{shot}", s.screenshot)
	protected.HandleFunc("GET /api/roots/{id}/inventory/{asset}", s.rootInventoryDetail)
	protected.HandleFunc("GET /api/roots/{id}/inventory/{asset}/links", s.rootInventoryLinks)
	protected.HandleFunc("GET /api/roots/{id}/changes", s.rootChanges)
	protected.HandleFunc("PUT /api/assets/{id}/review", s.reviewAsset)
	protected.HandleFunc("GET /api/assets/{id}/risk-review", s.riskReview)
	protected.HandleFunc("PUT /api/assets/{id}/risk-review", s.riskReview)
	protected.HandleFunc("GET /api/assets/{id}", s.assetDetail)
	protected.HandleFunc("PUT /api/assets/{id}/inactive", s.markInactive)
	protected.HandleFunc("GET /api/events", s.events)
	protected.HandleFunc("GET /api/summary", s.summary)
	protected.HandleFunc("GET /api/dictionaries", s.dictionaries)
	protected.HandleFunc("POST /api/dictionaries", s.uploadDictionary)
	protected.HandleFunc("GET /api/users", s.users)
	protected.HandleFunc("POST /api/users", s.createUser)
	protected.HandleFunc("PUT /api/users/{id}", s.updateUser)
	protected.HandleFunc("GET /api/system", s.system)
	protected.HandleFunc("GET /api/source-config", s.sources)
	protected.HandleFunc("PUT /api/source-config", s.sources)
	protected.HandleFunc("GET /api/execution-resources", s.executionResources)
	protected.HandleFunc("PUT /api/execution-resources", s.executionResources)
	protected.HandleFunc("GET /api/cdn-config", s.cdnConfig)
	protected.HandleFunc("PUT /api/cdn-config", s.cdnConfig)
	mux.Handle("/api/", s.auth(protected))
	var frontend fs.FS
	if s.WebDir != "" {
		frontend = os.DirFS(s.WebDir)
	}
	mux.Handle("/", web.Handler(frontend))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			if r.Header.Get("X-EASM-Request") != "1" {
				fail(w, 403, fmt.Errorf("missing request header"))
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" {
				u, e := url.Parse(origin)
				if e != nil || u.Host != r.Host {
					fail(w, 403, fmt.Errorf("cross-origin request rejected"))
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}
func (s *Server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, e := r.Cookie("easm_session")
		if e != nil {
			fail(w, 401, fmt.Errorf("login required"))
			return
		}
		var u user
		e = s.Store.SessionUser(r.Context(), core.Hash([]byte(cookie.Value))).Scan(&u.ID, &u.Username, &u.Role)
		if e != nil {
			fail(w, 401, fmt.Errorf("session expired"))
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.loginMu.Lock()
	if s.attempts == nil {
		s.attempts = map[string]loginAttempt{}
	}
	now := time.Now()
	for k, v := range s.attempts {
		if now.After(v.Until) {
			delete(s.attempts, k)
		}
	}
	a := s.attempts[host]
	if a.Until.IsZero() {
		a.Until = now.Add(10 * time.Minute)
	}
	a.Count++
	s.attempts[host] = a
	s.loginMu.Unlock()
	if a.Count > 20 {
		fail(w, 429, fmt.Errorf("too many login attempts; retry in ten minutes"))
		return
	}
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if e := decode(w, r, &input); e != nil {
		fail(w, 400, e)
		return
	}
	var u user
	var hash string
	e := s.Store.ReadRow(r.Context(), "SELECT id,username,role,password_hash FROM users WHERE username=$1", input.Username).Scan(&u.ID, &u.Username, &u.Role, &hash)
	if e != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(input.Password)) != nil {
		fail(w, 401, fmt.Errorf("invalid username or password"))
		return
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		fail(w, 500, e)
		return
	}
	token := hex.EncodeToString(b)
	if e = s.Store.CreateSession(r.Context(), core.Hash([]byte(token)), u.ID); e != nil {
		fail(w, 500, e)
		return
	}
	s.loginMu.Lock()
	delete(s.attempts, host)
	s.loginMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "easm_session", Value: token, Path: "/", HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteStrictMode, MaxAge: 43200})
	reply(w, 200, u)
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("easm_session"); e == nil {
		s.Store.DeleteSession(r.Context(), core.Hash([]byte(c.Value)))
	}
	http.SetCookie(w, &http.Cookie{Name: "easm_session", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.SecureCookie, SameSite: http.SameSiteStrictMode})
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) list(w http.ResponseWriter, r *http.Request, query string, args ...any) {
	rows, e := s.Store.Query(r.Context(), query, args...)
	if e != nil {
		slog.Error("database query failed", "error", e)
		fail(w, 500, fmt.Errorf("database query failed"))
		return
	}
	reply(w, 200, rows)
}
func (s *Server) projects(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, `SELECT p.*,(SELECT count(*) FROM roots WHERE project_id=p.id AND enabled) root_count,(SELECT count(*) FROM assets WHERE project_id=p.id) asset_count FROM projects p ORDER BY p.id`)
}

type projectInput struct {
	Name   string      `json:"name"`
	Policy core.Policy `json:"policy"`
}

func (s *Server) checkPolicy(ctx context.Context, p *core.Policy) error {
	if e := p.Validate(); e != nil {
		return e
	}
	if p.DictionaryID == 0 {
		if e := s.Store.ReadRow(ctx, "SELECT id FROM dictionaries ORDER BY id LIMIT 1").Scan(&p.DictionaryID); e != nil {
			return e
		}
	}
	var yes bool
	if e := s.Store.ReadRow(ctx, "SELECT EXISTS(SELECT 1 FROM dictionaries WHERE id=$1)", p.DictionaryID).Scan(&yes); e != nil {
		return e
	}
	if !yes {
		return fmt.Errorf("dictionary not found")
	}
	return nil
}
func (s *Server) createProject(w http.ResponseWriter, r *http.Request) {
	var in projectInput
	in.Policy = core.DefaultPolicy()
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 200 {
		fail(w, 400, fmt.Errorf("invalid project name"))
		return
	}
	if in.Policy.AllowPrivate && !admin(w, r) {
		return
	}
	if e := s.checkPolicy(r.Context(), &in.Policy); e != nil {
		fail(w, 400, e)
		return
	}
	pid, e := s.Store.CreateProject(r.Context(), in.Name, in.Policy)
	if e != nil {
		fail(w, 409, fmt.Errorf("project could not be created (name may already exist)"))
		return
	}
	reply(w, 201, map[string]int64{"id": pid})
}
func (s *Server) updateProject(w http.ResponseWriter, r *http.Request) {
	var in projectInput
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 200 {
		fail(w, 400, fmt.Errorf("invalid project name"))
		return
	}
	var oldRaw []byte
	if e := s.Store.ReadRow(r.Context(), "SELECT policy FROM projects WHERE id=$1", id(r)).Scan(&oldRaw); e != nil {
		fail(w, 404, fmt.Errorf("project not found"))
		return
	}
	var old core.Policy
	json.Unmarshal(oldRaw, &old)
	if old.AllowPrivate != in.Policy.AllowPrivate && !admin(w, r) {
		return
	}
	if e := s.checkPolicy(r.Context(), &in.Policy); e != nil {
		fail(w, 400, e)
		return
	}
	e := s.Store.UpdateProject(r.Context(), id(r), in.Name, in.Policy)
	if e != nil {
		fail(w, 409, fmt.Errorf("project update conflict"))
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) roots(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, "SELECT * FROM roots WHERE project_id=$1 ORDER BY name", id(r))
}
func (s *Server) addRoots(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domains []string `json:"domains"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if len(in.Domains) == 0 || len(in.Domains) > 10000 {
		fail(w, 400, fmt.Errorf("provide 1–10000 roots"))
		return
	}
	names := []string{}
	for _, v := range in.Domains {
		d, e := core.Domain(v)
		if e != nil {
			fail(w, 400, e)
			return
		}
		names = append(names, d)
	}
	count, e := s.Store.AddRoots(r.Context(), id(r), names)
	if e != nil {
		fail(w, 400, fmt.Errorf("invalid project"))
		return
	}
	reply(w, 200, map[string]int64{"imported": count})
}
func (s *Server) updateRoot(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	count, e := s.Store.SetRootEnabled(r.Context(), id(r), in.Enabled)
	if e != nil {
		fail(w, 500, e)
		return
	}
	if count == 0 {
		fail(w, 404, fmt.Errorf("root not found"))
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) startScan(w http.ResponseWriter, r *http.Request) {
	n, e := s.Store.StartScan(r.Context(), id(r), "manual")
	if e != nil {
		fail(w, 409, e)
		return
	}
	reply(w, 201, map[string]int64{"id": n})
}
func queryID(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)
	return n
}
func page(r *http.Request) (int, int) {
	p, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	if p < 1 {
		p = 1
	}
	if size < 1 || size > 200 {
		size = 50
	}
	return size, (p - 1) * size
}
func (s *Server) scans(w http.ResponseWriter, r *http.Request) {
	size, offset := page(r)
	if s.Store.Local != nil {
		s.list(w, r, `SELECT s.*,p.name project_name,count(*) OVER() total,(SELECT count(*) FROM jobs WHERE scan_id=s.id AND status IN ('succeeded','failed','cancelled')) completed_jobs,(SELECT count(*) FROM jobs WHERE scan_id=s.id) total_jobs FROM scans s JOIN projects p ON p.id=s.project_id WHERE ($1=0 OR s.project_id=$1) ORDER BY s.id DESC LIMIT $2 OFFSET $3`, queryID(r, "project_id"), size, offset)
		return
	}
	s.list(w, r, `SELECT s.*,p.name project_name,count(*) OVER() total,(SELECT count(*) FROM jobs WHERE scan_id=s.id AND status IN ('succeeded','failed','cancelled')) completed_jobs,(SELECT count(*) FROM jobs WHERE scan_id=s.id) total_jobs FROM scans s JOIN projects p ON p.id=s.project_id WHERE ($1::bigint=0 OR s.project_id=$1) ORDER BY s.id DESC LIMIT $2 OFFSET $3`, queryID(r, "project_id"), size, offset)
}
func (s *Server) scanDetail(w http.ResponseWriter, r *http.Request) {
	scans, e := s.Store.Query(r.Context(), "SELECT * FROM scans WHERE id=$1", id(r))
	if e != nil || len(scans) == 0 {
		fail(w, 404, fmt.Errorf("scan not found"))
		return
	}
	jobs, e := s.Store.Query(r.Context(), "SELECT j.*,r.name root FROM jobs j JOIN roots r ON r.id=j.root_id WHERE scan_id=$1 ORDER BY r.name,j.position", id(r))
	if e != nil {
		fail(w, 500, e)
		return
	}
	tasks, e := s.Store.Query(r.Context(), `SELECT kind,status,count(*) total,sum(attempts) attempts FROM probe_tasks WHERE scan_id=$1 GROUP BY kind,status ORDER BY kind,status`, id(r))
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"scan": scans[0], "jobs": jobs, "probe_tasks": tasks})
}
func (s *Server) cancel(w http.ResponseWriter, r *http.Request) {
	if e := s.Store.Cancel(r.Context(), id(r)); e != nil {
		fail(w, 409, e)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) retry(w http.ResponseWriter, r *http.Request) {
	if e := s.Store.Retry(r.Context(), id(r)); e != nil {
		fail(w, 409, e)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) raw(w http.ResponseWriter, r *http.Request) {
	var scan int64
	var generation int64
	if e := s.Store.ReadRow(r.Context(), "SELECT scan_id,generation FROM jobs WHERE id=$1", id(r)).Scan(&scan, &generation); e != nil {
		fail(w, 404, fmt.Errorf("job not found"))
		return
	}
	name := r.PathValue("file")
	if name != filepath.Base(name) || strings.Contains(name, "..") || !(strings.HasSuffix(name, ".stdout") || strings.HasSuffix(name, ".stderr") || name == "commands.json" || name == "wildcards.txt") {
		fail(w, 400, fmt.Errorf("invalid artifact"))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(name))
	http.ServeFile(w, r, filepath.Join(s.DataDir, "runs", fmt.Sprint(scan), fmt.Sprint(id(r)), fmt.Sprint(generation), name))
}
func (s *Server) assets(w http.ResponseWriter, r *http.Request) {
	size, offset := page(r)
	export := r.URL.Query().Get("export") == "csv"
	if export {
		size = 200001
		offset = 0
	}
	if s.Store.Local != nil {
		rows, e := s.Store.Query(r.Context(), `SELECT a.*,count(*) OVER() total FROM assets a WHERE ($1=0 OR project_id=$1) AND ($2='' OR kind=$2) AND ($3='' OR key LIKE '%'||$3||'%' OR data LIKE '%'||$3||'%') ORDER BY last_seen DESC,id DESC LIMIT $4 OFFSET $5`, queryID(r, "project_id"), r.URL.Query().Get("kind"), r.URL.Query().Get("q"), size, offset)
		if e != nil {
			fail(w, 500, e)
			return
		}
		if export {
			writeCSV(w, rows, []string{"id", "project_id", "kind", "key", "first_seen", "last_seen", "data"})
		} else {
			reply(w, 200, rows)
		}
		return
	}
	rows, e := s.Store.Query(r.Context(), `SELECT a.*,count(*) OVER() total FROM assets a WHERE ($1::bigint=0 OR project_id=$1) AND ($2='' OR kind=$2) AND ($3='' OR key ILIKE '%'||$3||'%' OR data::text ILIKE '%'||$3||'%') ORDER BY last_seen DESC,id DESC LIMIT $4 OFFSET $5`, queryID(r, "project_id"), r.URL.Query().Get("kind"), r.URL.Query().Get("q"), size, offset)
	if e != nil {
		fail(w, 500, e)
		return
	}
	if export {
		writeCSV(w, rows, []string{"id", "project_id", "kind", "key", "first_seen", "last_seen", "data"})
		return
	}
	reply(w, 200, rows)
}
func (s *Server) assetDetail(w http.ResponseWriter, r *http.Request) {
	rows, e := s.Store.Query(r.Context(), "SELECT * FROM assets WHERE id=$1", id(r))
	if e != nil || len(rows) == 0 {
		fail(w, 404, fmt.Errorf("asset not found"))
		return
	}
	obs, e := s.Store.Query(r.Context(), `SELECT o.*,j.scan_id,j.stage,r.name root FROM observations o JOIN jobs j ON j.id=o.job_id JOIN roots r ON r.id=o.root_id WHERE asset_id=$1 ORDER BY o.id DESC LIMIT 200`, id(r))
	if e != nil {
		fail(w, 500, e)
		return
	}
	rels, e := s.Store.Query(r.Context(), `SELECT r.*,a.kind from_kind,a.key from_key,b.kind to_kind,b.key to_key FROM relations r JOIN assets a ON a.id=r.from_asset JOIN assets b ON b.id=r.to_asset WHERE r.from_asset=$1 OR r.to_asset=$1 ORDER BY r.last_seen DESC LIMIT 500`, id(r))
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"asset": rows[0], "observations": obs, "relations": rels})
}
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	size, offset := page(r)
	export := r.URL.Query().Get("export") == "csv"
	if export {
		size = 200001
		offset = 0
	}
	day := r.URL.Query().Get("date")
	tz := r.URL.Query().Get("timezone")
	if tz == "" {
		tz = "Asia/Shanghai"
	}
	loc, e := time.LoadLocation(tz)
	if e != nil {
		fail(w, 400, e)
		return
	}
	var start, end *time.Time
	if day != "" {
		d, e := time.ParseInLocation("2006-01-02", day, loc)
		if e != nil {
			fail(w, 400, e)
			return
		}
		next := d.AddDate(0, 0, 1)
		start = &d
		end = &next
	}
	query := s.Store.SQL(`SELECT e.*,a.kind,a.key,j.scan_id,r.name root,count(*) OVER() total FROM events e JOIN assets a ON a.id=e.asset_id JOIN jobs j ON j.id=e.job_id JOIN roots r ON r.id=j.root_id WHERE ($1::bigint=0 OR e.project_id=$1) AND ($2='' OR e.category=$2) AND ($3='' OR a.kind=$3) AND ($4::timestamptz IS NULL OR e.created_at >= $4) AND ($5::timestamptz IS NULL OR e.created_at < $5) AND ($6::bigint=0 OR j.scan_id=$6) ORDER BY e.id DESC LIMIT $7 OFFSET $8`,
		`SELECT e.*,a.kind,a.key,j.scan_id,r.name root,count(*) OVER() total FROM events e JOIN assets a ON a.id=e.asset_id JOIN jobs j ON j.id=e.job_id JOIN roots r ON r.id=j.root_id WHERE ($1=0 OR e.project_id=$1) AND ($2='' OR e.category=$2) AND ($3='' OR a.kind=$3) AND ($4 IS NULL OR e.created_at >= $4) AND ($5 IS NULL OR e.created_at < $5) AND ($6=0 OR j.scan_id=$6) ORDER BY e.id DESC LIMIT $7 OFFSET $8`)
	rows, e := s.Store.Query(r.Context(), query, queryID(r, "project_id"), r.URL.Query().Get("category"), r.URL.Query().Get("kind"), start, end, queryID(r, "scan_id"), size, offset)
	if e != nil {
		fail(w, 500, e)
		return
	}
	if export {
		writeCSV(w, rows, []string{"id", "project_id", "category", "kind", "key", "root", "scan_id", "created_at", "before_data", "after_data"})
		return
	}
	reply(w, 200, rows)
}
func writeCSV(w http.ResponseWriter, rows []map[string]any, fields []string) {
	if len(rows) > 200000 {
		fail(w, 400, fmt.Errorf("export exceeds 200000 rows; narrow filters"))
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=easm-export.csv")
	w.Write([]byte{0xef, 0xbb, 0xbf})
	c := csv.NewWriter(w)
	defer c.Flush()
	c.Write(fields)
	for _, row := range rows {
		line := []string{}
		for _, k := range fields {
			v := row[k]
			value := fmt.Sprint(v)
			switch v.(type) {
			case map[string]any, []any:
				value = string(core.JSON(v))
			}
			if len(value) > 0 && strings.ContainsAny(value[:1], "=+-@\t\r") {
				value = "'" + value
			}
			line = append(line, value)
		}
		if e := c.Write(line); e != nil {
			return
		}
	}
}
func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	pid := queryID(r, "project_id")
	assets, e := s.Store.Query(r.Context(), s.Store.SQL("SELECT kind,count(*) count FROM assets WHERE ($1::bigint=0 OR project_id=$1) GROUP BY kind", "SELECT kind,count(*) count FROM assets WHERE ($1=0 OR project_id=$1) GROUP BY kind"), pid)
	if e != nil {
		fail(w, 500, e)
		return
	}
	events, e := s.Store.Query(r.Context(), s.Store.SQL("SELECT category,count(*) count FROM events WHERE ($1::bigint=0 OR project_id=$1) AND created_at>now()-interval '24 hours' GROUP BY category", "SELECT category,count(*) count FROM events WHERE ($1=0 OR project_id=$1) AND created_at>CAST(unixepoch('subsec')*1000000 AS INTEGER)-86400000000 GROUP BY category"), pid)
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"assets": assets, "events_24h": events})
}
func (s *Server) dictionaries(w http.ResponseWriter, r *http.Request) {
	s.list(w, r, "SELECT id,name,sha256,metadata,created_at FROM dictionaries ORDER BY id")
}
func (s *Server) uploadDictionary(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in struct {
		Name    string `json:"name"`
		Content string `json:"content"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 200 {
		fail(w, 400, fmt.Errorf("invalid dictionary name"))
		return
	}
	n, e := s.Store.AddDictionary(r.Context(), in.Name, []byte(in.Content), "user upload: "+current(r).Username)
	if e != nil {
		fail(w, 400, e)
		return
	}
	reply(w, 201, map[string]int64{"id": n})
}
func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	s.list(w, r, "SELECT id,username,role,created_at FROM users ORDER BY id")
}

type userInput struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in userInput
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if in.Username == "" || len(in.Username) > 100 || len(in.Password) < 12 || len(in.Password) > 72 || (in.Role != "admin" && in.Role != "member") {
		fail(w, 400, fmt.Errorf("username, role and a 12–72 byte password required"))
		return
	}
	h, e := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
	if e != nil {
		fail(w, 400, e)
		return
	}
	e = s.Store.CreateUser(r.Context(), in.Username, string(h), in.Role)
	if e != nil {
		fail(w, 409, fmt.Errorf("username already exists"))
		return
	}
	reply(w, 201, map[string]bool{"ok": true})
}
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	var in userInput
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if in.Role != "admin" && in.Role != "member" {
		fail(w, 400, fmt.Errorf("invalid role"))
		return
	}
	if id(r) == current(r).ID && in.Role != "admin" {
		fail(w, 400, fmt.Errorf("cannot demote your own administrator account"))
		return
	}
	hash := ""
	if in.Password != "" {
		if len(in.Password) < 12 || len(in.Password) > 72 {
			fail(w, 400, fmt.Errorf("password must contain 12–72 bytes"))
			return
		}
		b, e := bcrypt.GenerateFromPassword([]byte(in.Password), bcrypt.DefaultCost)
		if e != nil {
			fail(w, 400, e)
			return
		}
		hash = string(b)
	}
	if e := s.Store.UpdateUser(r.Context(), id(r), hash, in.Role); e != nil {
		if errors.Is(e, store.ErrUserNotFound) {
			fail(w, 404, e)
		} else {
			fail(w, 500, e)
		}
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	messages, e := s.Store.Query(r.Context(), "SELECT * FROM system_events ORDER BY id DESC LIMIT 100")
	if e != nil {
		fail(w, 500, e)
		return
	}
	jobs, e := s.Store.Query(r.Context(), "SELECT id,scan_id,stage,status,error,result,finished_at FROM jobs WHERE stage='passive' AND status IN ('succeeded','failed') ORDER BY id DESC LIMIT 20")
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"events": messages, "sources": jobs, "default_policy": core.DefaultPolicy(), "capabilities": core.RuntimeCapabilities()})
}
