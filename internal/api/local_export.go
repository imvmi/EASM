package api

import (
	"encoding/csv"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"easm/internal/storage/sqlite"
)

func (s *Server) localExportInventory(w http.ResponseWriter, r *http.Request, cte, order string, args []any) {
	fields := []string{"kind", "key", "review_status", "review_note", "root_last_seen", "data", "service_data", "project_id", "project_name", "roots", "risk_review_status", "risk_review_note", "redirect_target_key", "redirect_count", "network_scope", "network_evidence"}
	query := cte + ` SELECT kind,key,review_status,review_note,root_last_seen,data,service_data,project_id,project_name,roots,CASE WHEN kind='risk' THEN risk_review_status END risk_review_status,risk_review_note,redirect_target_key,redirect_count,network_scope,network_evidence FROM ordered ORDER BY ` + order
	rows, err := s.Store.Local.Reader.QueryContext(r.Context(), sqlite.Parameters(query), args...)
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer rows.Close()
	// A single WAL read statement streams a consistent export without collecting
	// the entire result in Go memory or holding the writer connection.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="inventory.csv"`)
	w.Write([]byte("\xef\xbb\xbf"))
	c := csv.NewWriter(w)
	if err := c.Write(fields); err != nil {
		return
	}
	for rows.Next() {
		values := make([]any, len(fields))
		dest := make([]any, len(fields))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			slog.Error("inventory export", "error", err)
			panic(http.ErrAbortHandler)
		}
		line := make([]string, len(fields))
		for i, v := range values {
			if v == nil {
				continue
			}
			if i == 4 {
				line[i] = sqlite.Time(v.(int64)).Format(time.RFC3339)
			} else {
				line[i] = fmt.Sprint(v)
			}
			trimmed := strings.TrimLeft(line[i], " ")
			if len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(trimmed[0])) {
				line[i] = "'" + line[i]
			}
		}
		if err := c.Write(line); err != nil {
			return
		}
	}
	if err := rows.Err(); err != nil {
		slog.Error("inventory export", "error", err)
		panic(http.ErrAbortHandler)
	}
	c.Flush()
}
