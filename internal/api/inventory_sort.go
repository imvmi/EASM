package api

import (
	"fmt"
	"net/http"
	"strings"
)

// These expressions are a closed whitelist, never SQL supplied by a caller.
// Multi-value columns use the smallest value across ALL scoped evidence, not
// the five samples returned for display. Counts likewise use deduplicated rows.
func inventorySortFields(kind string) map[string]string {
	array := func(expr string) string {
		return `CASE WHEN jsonb_typeof(` + expr + `)='array' THEN ` + expr + ` ELSE '[]'::jsonb END`
	}
	textMin := func(expr string) string {
		return `(SELECT min(NULLIF(v,'')) FROM jsonb_array_elements_text(` + array(expr) + `) v)`
	}
	ip := func(expr string) string {
		return `CASE WHEN pg_input_is_valid(` + expr + `,'inet') THEN (` + expr + `)::inet END`
	}
	count := func(kinds string) string {
		return `(SELECT count(*) FROM sort_neighbors b WHERE b.owner=n.id AND b.kind IN (` + kinds + `))`
	}
	neighbor := func(kind, expr string) string {
		return `(SELECT ` + expr + ` FROM sort_neighbors b WHERE b.owner=n.id AND b.kind='` + kind + `' ORDER BY 1 NULLS LAST LIMIT 1)`
	}
	backendMin := func(expr string) string {
		return `(SELECT min(` + expr + `) FROM jsonb_array_elements(` + array(`n.data->'backends'`) + `) b)`
	}
	fields := map[string]string{
		"network": `n.network_scope`,
		"key":     `n.key`, "project": `n.project_name`, "seen": `n.root_last_seen`,
		"roots":  `(SELECT min(r->>'name') FROM jsonb_array_elements(n.roots) r)`,
		"review": `CASE n.review_status WHEN 'unreviewed' THEN 0 WHEN 'confirmed' THEN 1 WHEN 'dependency' THEN 2 ELSE 3 END`,
	}
	svc := `COALESCE(n.service_data,n.data)`
	switch kind {
	case "risk":
		fields["disposition"] = `n.risk_review_status`
		fields["type"] = `n.data->>'risk_type'`
		fields["status"] = `n.data->>'status'`
		fields["takeover"] = `n.data->>'takeover'`
		fields["rule"] = `n.data->>'rule_id'`
	case "domain":
		fields["ips"] = neighbor("ip", ip(`b.key`))
		fields["cname"] = `(SELECT min(NULLIF(v,'')) FROM sort_neighbors b CROSS JOIN LATERAL jsonb_array_elements_text(` + array(`b.data->'cname'`) + `) v WHERE b.owner=n.id AND b.kind='dns')`
		fields["webs"] = count(`'web'`)
	case "ip":
		fields["key"] = ip(`n.key`)
		fields["domains"] = neighbor("domain", `NULLIF(b.key,'')`)
		fields["ports"] = neighbor("endpoint", `CASE WHEN substring(b.key from ':([0-9]+)$') ~ '^[0-9]{1,5}$' THEN substring(b.key from ':([0-9]+)$')::integer END`)
		fields["services"] = neighbor("service", `NULLIF(b.data->>'name','')`)
		fields["cdn"] = `(SELECT min(value) FROM (
 SELECT NULLIF(b.data->>'cdn_name','') value FROM sort_neighbors b WHERE b.owner=n.id AND b.kind='endpoint'
 UNION ALL SELECT NULLIF(w->>'cdn_name','') FROM sort_neighbors b CROSS JOIN LATERAL jsonb_array_elements(` + array(`b.data->'backends'`) + `) w WHERE b.owner=n.id AND b.kind='web' AND w->>'ip'=n.key
 ) evidence)`
	case "ports":
		fields["key"] = `CASE WHEN substring(n.key from ':([0-9]+)$') ~ '^[0-9]{1,5}$' THEN substring(n.key from ':([0-9]+)$')::integer END`
		fields["protocol"] = `lower(COALESCE(NULLIF(n.data->>'transport',''),'tcp'))`
		fields["name"] = `NULLIF(` + svc + `->>'name','')`
		fields["product"] = `NULLIF(concat_ws(' ',NULLIF(` + svc + `->>'product',''),NULLIF(` + svc + `->>'version','')),'')`
		fields["domains"] = neighbor("domain", `NULLIF(b.key,'')`)
		fields["tunnel"] = `NULLIF(` + svc + `->>'tunnel','')`
	case "web":
		fields["redirects"] = `n.redirect_count`
		fields["title"] = backendMin(`NULLIF(b->>'title','')`)
		fields["status"] = backendMin(`CASE WHEN b->>'status_code' ~ '^[0-9]{3}$' THEN (b->>'status_code')::integer END`)
		fields["tech"] = `(SELECT min(NULLIF(v,'')) FROM jsonb_array_elements(` + array(`n.data->'backends'`) + `) b CROSS JOIN LATERAL jsonb_array_elements_text(` + array(`b->'tech'`) + ` || jsonb_build_array(b->>'webserver')) v)`
		fields["backends"] = `(SELECT count(DISTINCT NULLIF(b->>'ip','')) FROM jsonb_array_elements(` + array(`n.data->'backends'`) + `) b)`
	case "certificate":
		fields["key"] = `COALESCE(NULLIF(n.data->>'subject_cn',''),n.key)`
		fields["issuer"] = `NULLIF(n.data->>'issuer_dn','')`
		fields["expires"] = `CASE WHEN pg_input_is_valid(n.data->>'not_after','timestamp with time zone') THEN (n.data->>'not_after')::timestamptz END`
		fields["domains"] = textMin(`n.data->'subject_an'`)
		fields["usage"] = count(`'tls','web'`)
	case "candidate":
		fields["reason"] = `NULLIF(n.data->>'reason','')`
		fields["certs"] = count(`'certificate'`)
	case "dns":
		fields["a"] = `(SELECT ` + ip(`v`) + ` FROM jsonb_array_elements_text(` + array(`n.data->'a'`) + ` || ` + array(`n.data->'aaaa'`) + `) v ORDER BY 1 NULLS LAST LIMIT 1)`
		fields["cname"] = textMin(`n.data->'cname'`)
	case "tls":
		fields["host"] = `NULLIF(n.data->>'host','')`
		fields["ip"] = ip(`n.data->>'ip'`)
		fields["version"] = `NULLIF(n.data->>'tls_version','')`
	}
	return fields
}

func inventorySortKey(r *http.Request) string {
	if key := r.URL.Query().Get("sort"); key != "" {
		return key
	}
	return "seen"
}

func inventoryOrder(r *http.Request) (string, error) {
	key := inventorySortKey(r)
	if _, ok := inventorySortFields(r.URL.Query().Get("kind"))[key]; !ok {
		return "", fmt.Errorf("invalid inventory sort")
	}
	dir := r.URL.Query().Get("direction")
	if dir == "" {
		dir = "asc"
		if key == "seen" {
			dir = "desc"
		}
	}
	if !oneOf(dir, "asc", "desc") {
		return "", fmt.Errorf("invalid inventory sort direction")
	}
	// Missing values remain last in both directions; key/id provide stable pages.
	dir = strings.ToUpper(dir)
	if key == "seen" {
		return `sort_value ` + dir + ` NULLS LAST,id ` + dir, nil
	}
	return `sort_value ` + dir + ` NULLS LAST,key ` + dir + `,id ` + dir, nil
}

func inventorySortCTE(r *http.Request, filter string) string {
	expr := inventorySortFields(r.URL.Query().Get("kind"))[inventorySortKey(r)]
	query := inventoryCTE + `, sort_nodes AS (SELECT * FROM catalog` + filter + `)`
	if strings.Contains(expr, "sort_neighbors") {
		query += strings.NewReplacer("neighbors", "sort_neighbors", "nodes", "sort_nodes").Replace(inventoryNeighborRows)
	}
	return query + `, ordered AS (SELECT n.*,` + expr + ` sort_value FROM sort_nodes n)`
}
