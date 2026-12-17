package api

// Each latest observation stays paired with its root until evidence expansion
// is complete. Project aggregation never constructs paths across root IDs.
// CROSS JOIN fixes the directed network expansion order: seek the asset's
// relations before joining destinations. SQLite otherwise chooses same-project
// asset cross-products when a new database has no optimizer statistics.
const localInventoryCTE = `WITH associations AS (
 SELECT o.asset_id id,o.root_id FROM observations o JOIN roots r ON r.id=o.root_id WHERE ($2=0 OR r.project_id=$2)
 UNION SELECT e.from_asset,e.root_id FROM relations e WHERE ($2=0 OR e.project_id=$2)
 UNION SELECT e.to_asset,e.root_id FROM relations e WHERE ($2=0 OR e.project_id=$2)
), ranked_observations AS MATERIALIZED (
 SELECT o.*,r.name root_name,row_number() OVER(PARTITION BY o.asset_id,o.root_id ORDER BY o.observed_at DESC,o.id DESC) rn
 FROM observations o JOIN roots r ON r.id=o.root_id JOIN assets a ON a.id=o.asset_id AND a.project_id=r.project_id
 WHERE ($2=0 OR a.project_id=$2) AND ($1=0 OR o.root_id=$1)
), latest AS MATERIALIZED (SELECT * FROM ranked_observations WHERE rn=1), chosen AS (
 SELECT *,row_number() OVER(PARTITION BY asset_id ORDER BY observed_at DESC,id DESC) selected FROM latest
), scoped_raw AS MATERIALIZED (
 SELECT a.id,a.project_id,p.name project_name,a.kind,a.key,
 CASE WHEN $1=0 AND a.kind='web' AND o.id IS NOT NULL THEN json_patch(coalesce(o.data,a.data),json_object(
 'backends',json((SELECT json_group_array(json_patch(b.value,json_object('root_id',l.root_id,'root_name',l.root_name)))
 FROM (SELECT * FROM latest WHERE asset_id=a.id ORDER BY root_id) l,json_each(CASE WHEN json_type(l.data,'$.backends')='array' THEN l.data->'backends' ELSE '[]' END) b)),
 'screenshots',json((SELECT json_group_array(json_patch(b.value,json_object('root_id',l.root_id,'root_name',l.root_name)))
 FROM (SELECT * FROM latest WHERE asset_id=a.id ORDER BY root_id) l,json_each(CASE WHEN json_type(l.data,'$.screenshots')='array' THEN l.data->'screenshots' ELSE '[]' END) b)))) ELSE coalesce(o.data,a.data) END data,
 a.inactive,a.first_seen,a.last_seen,CASE WHEN $1=0 THEN a.last_seen ELSE o.observed_at END root_last_seen,
 CASE WHEN $1=0 AND a.kind='web' AND o.id IS NOT NULL THEN 'aggregate' WHEN o.id IS NULL THEN 'project' ELSE 'root' END data_scope,
 o.root_id data_root_id,o.root_name data_root_name,coalesce(v.status,'unreviewed') review_status,coalesce(v.note,'') review_note,
 v.updated_at reviewed_at,u.username reviewed_by,coalesce(rv.status,'pending') risk_review_status,coalesce(rv.note,'') risk_review_note
 FROM assets a JOIN projects p ON p.id=a.project_id LEFT JOIN chosen o ON o.asset_id=a.id AND o.selected=1
 LEFT JOIN asset_reviews v ON v.asset_id=a.id LEFT JOIN users u ON u.id=v.updated_by LEFT JOIN risk_reviews rv ON rv.asset_id=a.id
 WHERE ($2=0 OR a.project_id=$2) AND ($1=0 OR EXISTS(SELECT 1 FROM associations m WHERE m.id=a.id AND m.root_id=$1))
), web_identities AS MATERIALIZED (
 SELECT *,easm_url(key) url_identity,easm_redirect(key,data) redirect_identity,easm_upgrade(key,data) upgrade_identity,easm_terminal(data) terminal FROM scoped_raw WHERE kind='web'
), redirect_candidates AS (
 SELECT src.id source_id,dst.id target_id,dst.key target_key,row_number() OVER(PARTITION BY src.id ORDER BY (dst.key=src.redirect_identity) DESC,dst.id) rn
 FROM web_identities src JOIN web_identities dst ON dst.project_id=src.project_id AND dst.url_identity=src.redirect_identity
 WHERE src.redirect_identity IS NOT NULL AND NOT dst.inactive AND dst.terminal
 AND EXISTS(SELECT 1 FROM associations m WHERE m.id=src.id AND ($1=0 OR m.root_id=$1))
 AND (src.upgrade_identity IS NOT NULL OR NOT EXISTS(SELECT 1 FROM associations m JOIN roots r ON r.id=m.root_id WHERE m.id=src.id AND ($1=0 OR m.root_id=$1) AND lower(r.name) IS NOT easm_url_host(src.key)))
 AND NOT EXISTS(SELECT 1 FROM associations m WHERE m.id=src.id AND ($1=0 OR m.root_id=$1) AND NOT coalesce((SELECT easm_backends_observed((SELECT so.data FROM latest so WHERE so.asset_id=src.id AND so.root_id=m.root_id),o.data) FROM latest o WHERE o.asset_id=dst.id AND o.root_id=m.root_id),0))
), redirect_pairs AS MATERIALIZED (SELECT source_id,target_id,target_key FROM redirect_candidates WHERE rn=1), network_sources AS (
 SELECT a.id,a.project_id,a.kind,a.key,o.root_id,o.data FROM scoped_raw a JOIN latest o ON o.asset_id=a.id
 UNION ALL SELECT a.id,a.project_id,a.kind,a.key,0,a.data FROM scoped_raw a WHERE $1=0 AND NOT EXISTS(SELECT 1 FROM latest o WHERE o.asset_id=a.id)
), network_direct AS MATERIALIZED (
 SELECT s.id,s.project_id,s.root_id,ip.value ip,easm_ip_network(ip.value) network FROM network_sources s,json_each(easm_addresses(s.kind,s.key,s.data)) ip
), network_evidence AS (
 SELECT id,ip,network FROM network_direct
 UNION SELECT a.id,d.ip,d.network FROM scoped_raw a CROSS JOIN relations e ON e.from_asset=a.id AND e.project_id=a.project_id AND ($1=0 OR e.root_id=$1)
 CROSS JOIN scoped_raw b ON b.id=e.to_asset AND b.project_id=a.project_id CROSS JOIN network_direct d ON d.id=b.id AND d.root_id=e.root_id
 WHERE a.kind='domain' AND ((e.type='dns_record' AND b.kind='dns') OR (e.type='serves' AND b.kind='web') OR (e.type='tls_binding' AND b.kind='tls'))
 UNION SELECT a.id,d.ip,d.network FROM scoped_raw a CROSS JOIN relations e ON e.to_asset=a.id AND e.project_id=a.project_id AND ($1=0 OR e.root_id=$1) AND e.type='presents'
 CROSS JOIN scoped_raw b ON b.id=e.from_asset AND b.project_id=a.project_id AND b.kind IN ('web','tls') CROSS JOIN network_direct d ON d.id=b.id AND d.root_id=e.root_id WHERE a.kind='certificate'
), network_summary AS (
 SELECT id,max(coalesce(network='external',0)) network_external,max(coalesce(network='internal',0)) network_internal,
 json_group_array(DISTINCT json_object('ip',ip,'network',coalesce(network,'unknown'))) network_evidence FROM network_evidence GROUP BY id
), scoped AS MATERIALIZED (
 SELECT a.*,rp.target_id redirect_target_id,rp.target_key redirect_target_key,(SELECT count(*) FROM redirect_pairs x WHERE x.target_id=a.id) redirect_count,
 coalesce(net.network_external,0) network_external,coalesce(net.network_internal,0) network_internal,
 CASE WHEN net.network_external AND net.network_internal THEN 'mixed' WHEN net.network_external THEN 'external' WHEN net.network_internal THEN 'internal' ELSE 'unknown' END network_scope,
 coalesce(net.network_evidence,'[]') network_evidence FROM scoped_raw a LEFT JOIN redirect_pairs rp ON rp.source_id=a.id LEFT JOIN network_summary net ON net.id=a.id
), catalog AS MATERIALIZED (
 SELECT a.*,CASE WHEN a.kind IN ('endpoint','service') THEN 'ports' ELSE a.kind END view_kind,svc.id service_id,svc.data service_data,
 (SELECT json_group_array(json_object('id',r.id,'name',r.name,'enabled',json(CASE WHEN r.enabled THEN 'true' ELSE 'false' END),'project_id',r.project_id,'project_name',a.project_name)) FROM
 (SELECT * FROM roots WHERE project_id=a.project_id ORDER BY name,id) r WHERE EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=a.id) OR EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=svc.id)) roots
 FROM scoped a LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.project_id=a.project_id AND svc.key=a.key
 WHERE a.kind<>'service' OR NOT EXISTS(SELECT 1 FROM scoped ep WHERE ep.kind='endpoint' AND ep.project_id=a.project_id AND ep.key=a.key)
) `

const localInventoryNeighborRows = `, neighbors AS (
 SELECT DISTINCT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen FROM nodes n JOIN relations e ON ($1=0 OR e.root_id=$1) AND e.project_id=n.project_id
 AND (e.from_asset=n.id OR e.to_asset=n.id OR e.from_asset=n.service_id OR e.to_asset=n.service_id)
 JOIN scoped b ON b.id=CASE WHEN e.from_asset=n.id OR e.from_asset=n.service_id THEN e.to_asset ELSE e.from_asset END WHERE b.id<>n.id AND b.redirect_target_id IS NULL
 UNION SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen FROM nodes n JOIN relations exposed ON n.kind='endpoint' AND exposed.to_asset=n.id AND ($1=0 OR exposed.root_id=$1) AND exposed.project_id=n.project_id AND exposed.type='exposes'
 JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=exposed.root_id AND dns.project_id=n.project_id AND dns.type='resolves_to' JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen FROM nodes n JOIN relations exposed ON n.kind='ip' AND exposed.from_asset=n.id AND ($1=0 OR exposed.root_id=$1) AND exposed.project_id=n.project_id AND exposed.type='exposes'
 JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=exposed.root_id AND runs.project_id=n.project_id AND runs.type='runs' JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
)`

const localInventoryNeighbors = localInventoryNeighborRows + `, ranked AS (
 SELECT *,row_number() OVER(PARTITION BY owner,kind ORDER BY id) rn FROM neighbors
), summaries AS (
 SELECT owner,kind,count(*) total,json_group_array(json_object('id',id,'key',key,'data',json(data))) FILTER(WHERE rn<=5) samples FROM ranked GROUP BY owner,kind
) SELECT n.*,coalesce((SELECT json_group_object(kind,json_object('total',total,'samples',json(samples))) FROM summaries WHERE owner=n.id),'{}') related FROM nodes n `

const localInventoryLinks = localInventoryCTE + `, direct AS (
 SELECT b.*,e.type relation_type,e.last_seen relation_seen,e.id relation_id,e.root_id evidence_root_id,
 CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN 'out' ELSE 'in' END direction
 FROM relations e JOIN scoped b ON b.id=CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN e.to_asset ELSE e.from_asset END
 WHERE ($1=0 OR e.root_id=$1) AND e.project_id=$2 AND (e.from_asset=$3 OR e.to_asset=$3 OR e.from_asset=$4 OR e.to_asset=$4)
 UNION ALL
 SELECT b.*,'resolves_via_ip',min(exposed.last_seen,dns.last_seen),-dns.id,dns.root_id,'in'
 FROM scoped n JOIN relations exposed ON n.kind='endpoint' AND n.id=$3 AND exposed.to_asset=n.id AND ($1=0 OR exposed.root_id=$1) AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=exposed.root_id AND dns.project_id=$2 AND dns.type='resolves_to' JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION ALL
 SELECT b.*,'service_via_endpoint',min(exposed.last_seen,runs.last_seen),-runs.id,runs.root_id,'out'
 FROM scoped n JOIN relations exposed ON n.kind='ip' AND n.id=$3 AND exposed.from_asset=n.id AND ($1=0 OR exposed.root_id=$1) AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=exposed.root_id AND runs.project_id=$2 AND runs.type='runs' JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
 UNION ALL
 SELECT b.*,'web_tls_backend',tls.observed_at,-b.id,tls.root_id,'out' FROM scoped b JOIN latest tls ON tls.asset_id=b.id AND b.kind='tls'
 WHERE $5<>'' AND tls.data->>'host'=$5 AND CAST(tls.data->>'port' AS TEXT)=$6
 AND EXISTS(SELECT 1 FROM scoped web,json_each(CASE WHEN json_type(web.data,'$.backends')='array' THEN web.data->'backends' ELSE '[]' END) backend
 WHERE web.id=$3 AND backend.value->>'ip'=tls.data->>'ip' AND ($1<>0 OR CAST(backend.value->>'root_id' AS INTEGER)=tls.root_id))
), filtered AS (SELECT * FROM direct WHERE ($7='' OR kind=$7)) `
