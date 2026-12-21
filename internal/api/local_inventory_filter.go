package api

import (
	"net/http"
	"strings"
)

func (s *Server) inventoryBase() string { return localInventoryCTE }
func (s *Server) inventoryNeighborSQL() string {
	return localInventoryNeighbors
}

func (s *Server) filterInventory(r *http.Request) (string, string, []any, error) {
	return inventoryFilter(r)
}

func localSortFields(kind string) map[string]string {
	array := func(expr string) string {
		return `CASE WHEN json_type(` + expr + `)='array' THEN ` + expr + ` ELSE '[]' END`
	}
	textMin := func(expr string) string { return `(SELECT min(nullif(value,'')) FROM json_each(` + array(expr) + `))` }
	neighbor := func(kind, expr string) string {
		return `(SELECT ` + expr + ` FROM sort_neighbors b WHERE b.owner=n.id AND b.kind='` + kind + `' ORDER BY 1 NULLS LAST LIMIT 1)`
	}
	count := func(kinds string) string {
		return `(SELECT count(*) FROM sort_neighbors b WHERE b.owner=n.id AND b.kind IN (` + kinds + `))`
	}
	backend := func(expr string) string {
		return `(SELECT min(` + expr + `) FROM json_each(` + array(`n.data->'backends'`) + `) b)`
	}
	fields := map[string]string{"network": "n.network_scope", "key": "n.key", "project": "n.project_name", "seen": "n.root_last_seen", "roots": `(SELECT min(value->>'name') FROM json_each(n.roots))`, "review": `CASE n.review_status WHEN 'unreviewed' THEN 0 WHEN 'confirmed' THEN 1 WHEN 'dependency' THEN 2 ELSE 3 END`}
	svc := `coalesce(n.service_data,n.data)`
	switch kind {
	case "risk":
		for k, v := range map[string]string{"disposition": "n.risk_review_status", "type": `n.data->>'risk_type'`, "status": `n.data->>'status'`, "takeover": `n.data->>'takeover'`, "rule": `n.data->>'rule_id'`} {
			fields[k] = v
		}
	case "domain":
		fields["ips"] = neighbor("ip", `easm_ip_sort(b.key)`)
		fields["cname"] = `(SELECT min(nullif(v.value,'')) FROM sort_neighbors b,json_each(` + array(`b.data->'cname'`) + `) v WHERE b.owner=n.id AND b.kind='dns')`
		fields["webs"] = count(`'web'`)
	case "ip":
		fields["key"] = `easm_ip_sort(n.key)`
		fields["domains"] = neighbor("domain", `nullif(b.key,'')`)
		fields["ports"] = neighbor("endpoint", `easm_port(b.key)`)
		fields["services"] = neighbor("service", `nullif(b.data->>'name','')`)
		fields["cdn"] = `(SELECT min(value) FROM (SELECT nullif(b.data->>'cdn_name','') value FROM sort_neighbors b WHERE b.owner=n.id AND b.kind='endpoint' UNION ALL SELECT nullif(w.value->>'cdn_name','') FROM sort_neighbors b,json_each(` + array(`b.data->'backends'`) + `) w WHERE b.owner=n.id AND b.kind='web' AND w.value->>'ip'=n.key))`
	case "ports":
		fields["key"] = `easm_port(n.key)`
		fields["protocol"] = `lower(coalesce(nullif(n.data->>'transport',''),'tcp'))`
		fields["name"] = `nullif(` + svc + `->>'name','')`
		fields["product"] = `nullif(trim(coalesce(` + svc + `->>'product','')||' '||coalesce(` + svc + `->>'version','')),'')`
		fields["domains"] = neighbor("domain", `nullif(b.key,'')`)
		fields["tunnel"] = `nullif(` + svc + `->>'tunnel','')`
	case "web":
		fields["redirects"] = `n.redirect_count`
		fields["title"] = backend(`nullif(b.value->>'title','')`)
		fields["status"] = backend(`CASE WHEN CAST(b.value->>'status_code' AS TEXT) GLOB '[0-9][0-9][0-9]' THEN CAST(b.value->>'status_code' AS INTEGER) END`)
		fields["tech"] = `(SELECT min(nullif(value,'')) FROM (SELECT t.value FROM json_each(` + array(`n.data->'backends'`) + `) b,json_each(` + array(`b.value->'tech'`) + `) t UNION ALL SELECT b.value->>'webserver' FROM json_each(` + array(`n.data->'backends'`) + `) b))`
		fields["backends"] = `(SELECT count(DISTINCT nullif(b.value->>'ip','')) FROM json_each(` + array(`n.data->'backends'`) + `) b)`
	case "certificate":
		fields["key"] = `coalesce(nullif(n.data->>'subject_cn',''),n.key)`
		fields["issuer"] = `nullif(n.data->>'issuer_dn','')`
		fields["expires"] = `easm_time(n.data->>'not_after')`
		fields["domains"] = textMin(`n.data->'subject_an'`)
		fields["usage"] = count(`'tls','web'`)
	case "candidate":
		fields["reason"] = `nullif(n.data->>'reason','')`
		fields["certs"] = count(`'certificate'`)
	case "dns":
		fields["a"] = `(SELECT easm_ip_sort(value) FROM (SELECT value FROM json_each(` + array(`n.data->'a'`) + `) UNION ALL SELECT value FROM json_each(` + array(`n.data->'aaaa'`) + `)) ORDER BY 1 NULLS LAST LIMIT 1)`
		fields["cname"] = textMin(`n.data->'cname'`)
	case "tls":
		fields["host"] = `nullif(n.data->>'host','')`
		fields["ip"] = `easm_ip_sort(n.data->>'ip')`
		fields["version"] = `nullif(n.data->>'tls_version','')`
	}
	return fields
}

func (s *Server) sortedInventory(r *http.Request, filter string) string {
	expr := localSortFields(r.URL.Query().Get("kind"))[inventorySortKey(r)]
	query := localInventoryCTE + `, sort_nodes AS MATERIALIZED (SELECT * FROM catalog` + filter + `)`
	if strings.Contains(expr, "sort_neighbors") {
		query += strings.NewReplacer("neighbors", "sort_neighbors", "nodes", "sort_nodes").Replace(localInventoryNeighborRows)
	}
	return query + `, ordered AS (SELECT n.*,` + expr + ` sort_value FROM sort_nodes n)`
}
