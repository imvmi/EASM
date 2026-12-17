package api

import (
	"net/http"
	"strings"
)

func (s *Server) inventoryBase() string { return s.Store.SQL(inventoryCTE, localInventoryCTE) }
func (s *Server) inventoryNeighborSQL() string {
	return s.Store.SQL(inventoryNeighbors, localInventoryNeighbors)
}

func (s *Server) filterInventory(r *http.Request) (string, string, []any, error) {
	filter, order, args, err := inventoryFilter(r)
	if err != nil || s.Store.Local == nil {
		return filter, order, args, err
	}
	network, _ := inventoryNetworkFilter(r)
	filter = ` WHERE view_kind=$3 AND ($4='' OR key LIKE '%'||$4||'%' OR data LIKE '%'||$4||'%' OR service_data LIKE '%'||$4||'%')
 AND ($5='' OR review_status=$5) AND ($6='' OR ($6='inactive' AND inactive) OR ($6='observed' AND NOT inactive))
 AND ($7='' OR coalesce(CAST(data->>'port' AS TEXT),CAST(easm_port(key) AS TEXT))=$7)
 AND ($8='' OR coalesce(service_data,data)->>'name' LIKE '%'||$8||'%')
 AND (($9='' AND $10='') OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_type(data,'$.backends')='array' THEN data->'backends' ELSE '[]' END) b
 WHERE ($9='' OR CAST(b.value->>'status_code' AS TEXT)=$9) AND ($10='' OR b.value->>'webserver' LIKE '%'||$10||'%' OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_type(b.value,'$.tech')='array' THEN b.value->'tech' ELSE '[]' END) t WHERE t.value LIKE '%'||$10||'%'))))
 AND ($11='' OR easm_time(data->>'not_after')>=easm_time($11)) AND ($12='' OR easm_time(data->>'not_after')<easm_time($12)+86400000000)
 AND ($13='' OR ($13='unlinked' AND roots='[]') OR ($13='linked' AND roots<>'[]')) AND ($14='' OR data->>'status'=$14) AND ($15='' OR risk_review_status=$15) AND (` + network + `)`
	if r.URL.Query().Get("include_redirects") != "true" {
		filter += ` AND redirect_target_id IS NULL`
	}
	return filter, order, args, nil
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
	if s.Store.Local == nil {
		return inventorySortCTE(r, filter)
	}
	expr := localSortFields(r.URL.Query().Get("kind"))[inventorySortKey(r)]
	query := localInventoryCTE + `, sort_nodes AS MATERIALIZED (SELECT * FROM catalog` + filter + `)`
	if strings.Contains(expr, "sort_neighbors") {
		query += strings.NewReplacer("neighbors", "sort_neighbors", "nodes", "sort_nodes").Replace(localInventoryNeighborRows)
	}
	return query + `, ordered AS (SELECT n.*,` + expr + ` sort_value FROM sort_nodes n)`
}
