-- Address evidence classification, independent of active probing policy.
CREATE OR REPLACE FUNCTION asset_ip_network(value text) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE address inet;
BEGIN
 IF value IS NULL OR value ~ '[/%%[:space:]]' OR NOT pg_input_is_valid(value,'inet') THEN RETURN NULL; END IF;
 address := value::inet;
 IF family(address)=6 AND address <<= '::ffff:0:0/96'::inet THEN
  address := '0.0.0.0'::inet + (address - '::ffff:0.0.0.0'::inet);
 END IF;
 IF address <<= ANY(ARRAY['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','fc00::/7','fe80::/10','::1/128']::inet[]) THEN RETURN 'internal'; END IF;
 IF family(address)=4 THEN
  IF address <<= ANY(ARRAY['0.0.0.0/8','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4']::inet[]) THEN RETURN NULL; END IF;
 ELSE
  IF NOT address <<= '2000::/3'::inet OR address <<= ANY(ARRAY['2001::/32','2001:2::/48','2001:10::/28','2001:20::/28','2001:db8::/32','2002::/16','3fff::/20']::inet[]) THEN RETURN NULL; END IF;
 END IF;
 RETURN 'external';
END $$;

-- Only address-bearing fields: never resolver IPs, certificate SANs, Location,
-- banners or arbitrary strings in raw evidence.
CREATE OR REPLACE FUNCTION asset_network_addresses(kind text, key text, data jsonb) RETURNS SETOF text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE ROWS 8 AS $$
BEGIN
 RETURN QUERY
 SELECT DISTINCT value FROM (
  SELECT key value WHERE kind='ip'
  UNION ALL SELECT data->>'ip' WHERE kind IN ('endpoint','service','tls')
  UNION ALL SELECT trim(both '[]' from regexp_replace(key,':[0-9]+$','')) WHERE kind IN ('endpoint','service')
  UNION ALL SELECT v #>> '{}' FROM jsonb_path_query(data,'$.backends[*].ip') v WHERE kind='web'
  UNION ALL SELECT v #>> '{}' FROM jsonb_path_query(data,'$.a[*]') v WHERE kind IN ('dns','domain')
  UNION ALL SELECT v #>> '{}' FROM jsonb_path_query(data,'$.aaaa[*]') v WHERE kind IN ('dns','domain')
  UNION ALL SELECT v #>> '{}' FROM jsonb_path_query(data,'$.evidence.dns[*].ips[*]') v WHERE kind='risk'
 ) addresses WHERE value IS NOT NULL;
END
$$;
