package api

import (
	"context"
	"fmt"
	"os"
	"testing"
)

func BenchmarkLocalInventory6000(b *testing.B) {
	f := newLocalEvidenceFixture(b)
	f.exec(`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<1000), kinds(kind) AS (VALUES('domain'),('ip'),('endpoint'),('service'),('web'),('certificate'))
 INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen)
 SELECT ?,kind,CASE kind WHEN 'domain' THEN 'host-'||n||'.first.test' WHEN 'ip' THEN '8.8.'||(n/256)||'.'||(n%256)
 WHEN 'endpoint' THEN '8.8.'||(n/256)||'.'||(n%256)||':443' WHEN 'service' THEN '8.8.'||(n/256)||'.'||(n%256)||':443'
 WHEN 'web' THEN 'https://host-'||n||'.first.test' ELSE 'cert-'||n END,
 CASE kind WHEN 'web' THEN json_object('backends',json_array(json_object('ip','8.8.'||(n/256)||'.'||(n%256),'status_code',200)))
 WHEN 'service' THEN json_object('name','https') ELSE '{}' END,'volume',1,1 FROM seq,kinds`, f.project)
	f.exec(`INSERT INTO observations(asset_id,job_id,root_id,source,data,generation,observed_at) SELECT id,?,?,'volume',data,1,1 FROM assets`, f.job, f.root)
	f.exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen)
 SELECT ?,?,ip.id,ep.id,'exposes',?,1,1 FROM assets ip JOIN assets ep ON ep.kind='endpoint' AND ep.key=ip.key||':443' WHERE ip.kind='ip'`, f.project, f.root, f.job)
	f.exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen)
 SELECT ?,?,d.id,ip.id,'resolves_to',?,1,1 FROM assets d JOIN assets web ON web.kind='web' AND web.key='https://'||d.key
 JOIN assets ip ON ip.kind='ip' AND ip.key=json_extract(web.data,'$.backends[0].ip') WHERE d.kind='domain'`, f.project, f.root, f.job)
	for _, query := range []string{"view=summary", "kind=ports", "kind=ports&sort=domains", "kind=web"} {
		b.Run(query, func(b *testing.B) {
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f.call("GET", fmt.Sprintf("/api/inventory?project_id=%d&%s", f.project, query), nil, 200)
			}
		})
	}
	if os.Getenv("EASM_EXPLAIN") != "" {
		rows, err := f.s.Query(context.Background(), "EXPLAIN QUERY PLAN "+localInventoryCTE+" SELECT * FROM catalog", 0, f.project)
		if err != nil {
			b.Fatal(err)
		}
		for _, row := range rows {
			b.Log(row)
		}
	}
}
