package store

import (
	"context"
	"fmt"
	"strings"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

type KnownDomainPreviewRow struct {
	Input       string `json:"input"`
	Name        string `json:"name"`
	RootID      int64  `json:"root_id"`
	RootName    string `json:"root_name"`
	Status      string `json:"status"`
	SeedID      int64  `json:"seed_id"`
	AssetExists bool   `json:"asset_exists"`
}
type KnownDomainPreview struct {
	Rows     []KnownDomainPreviewRow `json:"rows"`
	Token    string                  `json:"token"`
	Accepted int                     `json:"accepted"`
}

func previewKnownDomains(ctx context.Context, tx pgx.Tx, project, root int64, domains []string) (KnownDomainPreview, error) {
	return previewKnownDomainsRows(ctx, func(query string, args ...any) ([]map[string]any, error) { return Rows(ctx, tx, query, args...) }, false, project, root, domains)
}

func previewKnownDomainsRows(ctx context.Context, query func(string, ...any) ([]map[string]any, error), local bool, project, root int64, domains []string) (KnownDomainPreview, error) {
	out := KnownDomainPreview{Rows: []KnownDomainPreviewRow{}}
	if len(domains) == 0 || len(domains) > 10000 {
		return out, fmt.Errorf("请提供 1–10000 个域名")
	}
	projects, err := query(`SELECT id FROM projects WHERE id=$1`, project)
	if err != nil {
		return out, err
	}
	if len(projects) == 0 {
		return out, fmt.Errorf("项目不存在")
	}
	rootSQL := `SELECT id,name,enabled FROM roots WHERE project_id=$1 ORDER BY length(name) DESC,name`
	if !local {
		rootSQL += " FOR SHARE"
	}
	roots, err := query(rootSQL, project)
	if err != nil {
		return out, err
	}
	if root != 0 {
		found := false
		for _, r := range roots {
			if r["id"] == root {
				found = true
			}
		}
		if !found {
			return out, fmt.Errorf("根域名不属于所选项目")
		}
	}
	names := []string{}
	for _, input := range domains {
		if len(input) > 1024 {
			return out, fmt.Errorf("单条域名过长")
		}
		if name, e := core.Domain(input); e == nil {
			names = append(names, name)
		}
	}
	knownSQL := `SELECT id,name,root_id,enabled FROM known_domains WHERE project_id=$1 AND name=ANY($2)`
	assetsSQL := `SELECT key FROM assets WHERE project_id=$1 AND kind='domain' AND key=ANY($2)`
	var namesArg any = names
	if local {
		namesArg = string(core.JSON(names))
		knownSQL = `SELECT id,name,root_id,enabled FROM known_domains WHERE project_id=$1 AND name IN (SELECT value FROM json_each($2))`
		assetsSQL = `SELECT key FROM assets WHERE project_id=$1 AND kind='domain' AND key IN (SELECT value FROM json_each($2))`
	}
	known, err := query(knownSQL, project, namesArg)
	if err != nil {
		return out, err
	}
	byName := map[string]map[string]any{}
	for _, k := range known {
		byName[k["name"].(string)] = k
	}
	assets, err := query(assetsSQL, project, namesArg)
	if err != nil {
		return out, err
	}
	assetNames := map[string]bool{}
	for _, a := range assets {
		assetNames[a["key"].(string)] = true
	}
	seen := map[string]bool{}
	for _, input := range domains {
		row := KnownDomainPreviewRow{Input: input, Status: "invalid"}
		name, e := core.Domain(input)
		if e != nil {
			out.Rows = append(out.Rows, row)
			continue
		}
		row.Name = name
		row.AssetExists = assetNames[name]
		if seen[name] {
			row.Status = "duplicate"
			out.Rows = append(out.Rows, row)
			continue
		}
		seen[name] = true
		row.Status = "unmatched"
		k := byName[name]
		for _, r := range roots {
			if root != 0 && r["id"] != root {
				continue
			}
			// Existing seeds retain their established evidence root.
			if root == 0 && k != nil && r["id"] != k["root_id"] {
				continue
			}
			if !core.InScope(name, r["name"].(string)) {
				continue
			}
			row.RootID = r["id"].(int64)
			row.RootName = r["name"].(string)
			row.Status = "new"
			if !r["enabled"].(bool) {
				row.Status = "root_disabled"
			} else if k != nil {
				row.SeedID = k["id"].(int64)
				if k["root_id"] != row.RootID {
					row.Status = "root_conflict"
				} else if k["enabled"].(bool) {
					row.Status = "existing"
				} else {
					row.Status = "reenable"
				}
			}
			break
		}
		if row.Status == "new" || row.Status == "existing" || row.Status == "reenable" {
			out.Accepted++
		}
		out.Rows = append(out.Rows, row)
	}
	out.Token = core.Hash(core.JSON([]any{project, root, out.Rows}))
	return out, nil
}

func (s *Store) PreviewKnownDomains(ctx context.Context, project, root int64, domains []string) (KnownDomainPreview, error) {
	if s.Local != nil {
		return s.localPreviewKnown(ctx, project, root, domains)
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return KnownDomainPreview{}, e
	}
	defer tx.Rollback(ctx)
	p, e := previewKnownDomains(ctx, tx, project, root, domains)
	if e != nil {
		return p, e
	}
	return p, tx.Commit(ctx)
}

var ErrKnownPreviewChanged = fmt.Errorf("预览已变化，请重新校验后导入")

func (s *Store) ImportKnownDomains(ctx context.Context, project, root, actor int64, domains []string, note, token string) ([]int64, error) {
	if len(note) > 1000 {
		return nil, fmt.Errorf("备注最多 1000 字节")
	}
	if s.Local != nil {
		return s.localImportKnown(ctx, project, root, actor, domains, note, token)
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, `SELECT id FROM projects WHERE id=$1 FOR UPDATE`, project); e != nil {
		return nil, e
	}
	p, e := previewKnownDomains(ctx, tx, project, root, domains)
	if e != nil {
		return nil, e
	}
	if token == "" || p.Token != token {
		return nil, ErrKnownPreviewChanged
	}
	if p.Accepted == 0 {
		return nil, fmt.Errorf("没有可导入的域名")
	}
	ids := []int64{}
	for _, r := range p.Rows {
		if r.Status != "new" && r.Status != "existing" && r.Status != "reenable" {
			continue
		}
		if r.Status == "existing" {
			ids = append(ids, r.SeedID)
			continue
		}
		var id int64
		e = tx.QueryRow(ctx, `INSERT INTO known_domains(project_id,root_id,name,note,created_by,updated_by) VALUES($1,$2,$3,$4,$5,$5)
 ON CONFLICT(project_id,name) DO UPDATE SET enabled=true,updated_by=$5,updated_at=now(),note=CASE WHEN $4='' THEN known_domains.note ELSE $4 END RETURNING id`, project, r.RootID, r.Name, strings.TrimSpace(note), actor).Scan(&id)
		if e != nil {
			return nil, e
		}
		ids = append(ids, id)
	}
	return ids, tx.Commit(ctx)
}

func (s *Store) StartKnownDomainScan(ctx context.Context, project int64, ids []int64) (int64, error) {
	if len(ids) == 0 || len(ids) > 10000 {
		return 0, fmt.Errorf("请选择 1–10000 个已知域名")
	}
	seen := map[int64]bool{}
	unique := []int64{}
	for _, id := range ids {
		if id <= 0 {
			return 0, fmt.Errorf("invalid seed id")
		}
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}
	if s.Local != nil {
		return s.Local.StartScan(ctx, project, "known-domains", unique)
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback(ctx)
	id, e := startScanWithSeeds(ctx, tx, project, "known-domains", unique)
	if e != nil {
		return 0, e
	}
	return id, tx.Commit(ctx)
}
