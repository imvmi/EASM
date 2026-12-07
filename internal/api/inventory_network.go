package api

import (
	"fmt"
	"net/http"
)

// Keep evidence per root until after relation expansion: shared certificates or
// addresses must not carry one root's observations into another root's view.
const inventoryNetworkCTE = `, network_observations AS (
 SELECT DISTINCT ON (o.asset_id,o.root_id) a.id,a.project_id,a.kind,a.key,o.root_id,o.data
 FROM scoped_raw a JOIN observations o ON o.asset_id=a.id
 JOIN roots r ON r.id=o.root_id AND r.project_id=a.project_id
 WHERE ($1::bigint=0 OR o.root_id=$1)
 ORDER BY o.asset_id,o.root_id,o.observed_at DESC,o.id DESC
), network_sources AS (
 SELECT * FROM network_observations
 UNION ALL
 SELECT a.id,a.project_id,a.kind,a.key,0::bigint,a.data FROM scoped_raw a
 WHERE $1::bigint=0 AND NOT EXISTS(SELECT 1 FROM network_observations o WHERE o.id=a.id)
), network_direct AS (
 SELECT s.id,s.project_id,s.root_id,ip,asset_ip_network(ip) network
 FROM network_sources s CROSS JOIN LATERAL asset_network_addresses(s.kind,s.key,s.data) ip
), network_evidence AS (
 SELECT id,ip,network FROM network_direct
 UNION
 SELECT a.id,d.ip,d.network FROM scoped_raw a
 JOIN relations e ON e.from_asset=a.id AND e.project_id=a.project_id AND ($1::bigint=0 OR e.root_id=$1)
 JOIN scoped_raw b ON b.id=e.to_asset AND b.project_id=a.project_id
 JOIN network_direct d ON d.id=b.id AND d.root_id=e.root_id
 WHERE a.kind='domain' AND ((e.type='dns_record' AND b.kind='dns') OR (e.type='serves' AND b.kind='web') OR (e.type='tls_binding' AND b.kind='tls'))
 UNION
 SELECT a.id,d.ip,d.network FROM scoped_raw a
 JOIN relations e ON e.to_asset=a.id AND e.project_id=a.project_id AND ($1::bigint=0 OR e.root_id=$1) AND e.type='presents'
 JOIN scoped_raw b ON b.id=e.from_asset AND b.project_id=a.project_id AND b.kind IN ('web','tls')
 JOIN network_direct d ON d.id=b.id AND d.root_id=e.root_id
 WHERE a.kind='certificate'
), network_summary AS (
 SELECT id,COALESCE(bool_or(network='external'),false) network_external,
 COALESCE(bool_or(network='internal'),false) network_internal,
 jsonb_agg(DISTINCT jsonb_build_object('ip',ip,'network',COALESCE(network,'unknown'))) network_evidence
 FROM network_evidence GROUP BY id
)`

// Closed whitelist shared by summaries, lists and exports.
func inventoryNetworkFilter(r *http.Request) (string, error) {
	switch r.URL.Query().Get("network") {
	case "", "all":
		return "true", nil
	case "external":
		return "network_external", nil
	case "internal":
		return "network_internal", nil
	case "unknown":
		return "NOT network_external AND NOT network_internal", nil
	default:
		return "", fmt.Errorf("invalid network filter")
	}
}
