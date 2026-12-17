package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"easm/internal/storage/sqlite"
)

func localPreviewTx(ctx context.Context, tx *sql.Tx, project, root int64, domains []string) (KnownDomainPreview, error) {
	return previewKnownDomainsRows(ctx, func(query string, args ...any) ([]map[string]any, error) {
		rows, err := tx.QueryContext(ctx, sqlite.Parameters(query), args...)
		if err != nil {
			return nil, err
		}
		return sqlite.Maps(rows)
	}, true, project, root, domains)
}

func (s *Store) localPreviewKnown(ctx context.Context, project, root int64, domains []string) (KnownDomainPreview, error) {
	tx, err := s.Local.Reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return KnownDomainPreview{}, err
	}
	defer tx.Rollback()
	preview, err := localPreviewTx(ctx, tx, project, root, domains)
	if err != nil {
		return preview, err
	}
	return preview, tx.Commit()
}

func (s *Store) localImportKnown(ctx context.Context, project, root, actor int64, domains []string, note, token string) (ids []int64, err error) {
	err = s.Local.Write(ctx, func(tx *sql.Tx) error {
		p, err := localPreviewTx(ctx, tx, project, root, domains)
		if err != nil {
			return err
		}
		if token == "" || p.Token != token {
			return ErrKnownPreviewChanged
		}
		if p.Accepted == 0 {
			return fmt.Errorf("没有可导入的域名")
		}
		for _, r := range p.Rows {
			if r.Status == "existing" {
				ids = append(ids, r.SeedID)
				continue
			}
			if r.Status != "new" && r.Status != "reenable" {
				continue
			}
			var id int64
			now := sqlite.Timestamp(time.Now())
			err = tx.QueryRowContext(ctx, `INSERT INTO known_domains(project_id,root_id,name,note,created_by,updated_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)
 ON CONFLICT(project_id,name) DO UPDATE SET enabled=1,updated_by=excluded.updated_by,updated_at=excluded.updated_at,note=CASE WHEN excluded.note='' THEN known_domains.note ELSE excluded.note END RETURNING id`, project, r.RootID, r.Name, strings.TrimSpace(note), actor, actor, now, now).Scan(&id)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	return
}
