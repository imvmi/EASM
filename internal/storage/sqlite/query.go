package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

var positionalParameter = regexp.MustCompile(`\$([1-9][0-9]*)`)

// PostgreSQL numbers arguments by index, while SQLite's $n names bind in order
// of appearance. ?n preserves indexed arguments, including repeated parameters.
func Parameters(query string) string { return positionalParameter.ReplaceAllString(query, `?$1`) }

func Arguments(args []any) []any {
	out := append([]any(nil), args...)
	for i, v := range out {
		switch v := v.(type) {
		case time.Time:
			out[i] = Timestamp(v)
		case *time.Time:
			if v == nil {
				out[i] = nil
			} else {
				out[i] = Timestamp(*v)
			}
		}
	}
	return out
}

func (db *DB) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	rows, err := db.Reader.QueryContext(ctx, Parameters(query), Arguments(args)...)
	if err != nil {
		return nil, err
	}
	return Maps(rows)
}

// Maps preserves the public API's JSON/boolean/time values across backends.
func Maps(rows *sql.Rows) ([]map[string]any, error) {
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := map[string]any{}
		for i, name := range columns {
			value := values[i]
			switch name {
			case "policy", "cdn_config", "data", "metadata", "result", "resources", "before_data", "after_data", "value", "timings", "result_generation", "meta", "record", "roots", "service_data", "network_evidence", "related", "evidence_data":
				if raw, ok := value.(string); ok {
					var decoded any
					if json.Unmarshal([]byte(raw), &decoded) == nil {
						value = decoded
					}
				}
			case "enabled", "root_enabled", "inactive", "targeted", "online", "has_children", "network_external", "network_internal":
				if n, ok := value.(int64); ok {
					value = n != 0
				}
			default:
				if strings.HasSuffix(name, "_at") || strings.HasSuffix(name, "_seen") || name == "next_run" || name == "lease_until" {
					if n, ok := value.(int64); ok {
						value = Time(n)
					}
				}
			}
			row[name] = value
		}
		out = append(out, row)
	}
	return out, rows.Err()
}
