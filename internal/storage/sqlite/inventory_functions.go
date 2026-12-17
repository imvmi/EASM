package sqlite

import (
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	driverSQLite "modernc.org/sqlite"
)

func init() {
	register := func(name string, n int32, fn func([]driver.Value) driver.Value) {
		driverSQLite.MustRegisterDeterministicScalarFunction(name, n, func(_ *driverSQLite.FunctionContext, a []driver.Value) (driver.Value, error) { return fn(a), nil })
	}
	register("easm_ip_network", 1, func(a []driver.Value) driver.Value { return ipNetwork(sqlText(a[0])) })
	register("easm_addresses", 3, func(a []driver.Value) driver.Value {
		return networkAddresses(sqlText(a[0]), sqlText(a[1]), object(a[2]))
	})
	register("easm_url", 1, func(a []driver.Value) driver.Value { return nullable(urlIdentity(sqlText(a[0]))) })
	register("easm_url_host", 1, func(a []driver.Value) driver.Value {
		u, err := url.Parse(urlIdentity(sqlText(a[0])))
		if err != nil {
			return nil
		}
		return nullable(u.Hostname())
	})
	register("easm_redirect", 2, func(a []driver.Value) driver.Value {
		return nullable(redirectTarget(sqlText(a[0]), object(a[1]), false))
	})
	register("easm_upgrade", 2, func(a []driver.Value) driver.Value {
		return nullable(redirectTarget(sqlText(a[0]), object(a[1]), true))
	})
	register("easm_terminal", 1, func(a []driver.Value) driver.Value {
		if terminal(object(a[0])) {
			return int64(1)
		}
		return int64(0)
	})
	register("easm_backends_observed", 2, func(a []driver.Value) driver.Value {
		if backendsObserved(object(a[0]), object(a[1])) {
			return int64(1)
		}
		return int64(0)
	})
	register("easm_port", 1, func(a []driver.Value) driver.Value {
		_, port, err := net.SplitHostPort(sqlText(a[0]))
		if err != nil {
			parts := strings.Split(sqlText(a[0]), ":")
			port = parts[len(parts)-1]
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 0 || n > 99999 {
			return nil
		}
		return int64(n)
	})
	register("easm_ip_sort", 1, func(a []driver.Value) driver.Value {
		ip, err := netip.ParseAddr(sqlText(a[0]))
		if err != nil || ip.Zone() != "" {
			return nil
		}
		if ip.Is4() {
			v := ip.As4()
			return "4" + hex.EncodeToString(v[:])
		}
		v := ip.As16()
		return "6" + hex.EncodeToString(v[:])
	})
	register("easm_time", 1, func(a []driver.Value) driver.Value {
		v := sqlText(a[0])
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05-07", "2006-01-02 15:04:05", "2006-01-02"} {
			if t, err := time.Parse(layout, v); err == nil {
				return Timestamp(t)
			}
		}
		return nil
	})
}

func sqlText(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(v)
	}
}
func nullable(s string) driver.Value {
	if s == "" {
		return nil
	}
	return s
}
func object(v any) map[string]any {
	m := map[string]any{}
	_ = json.Unmarshal([]byte(sqlText(v)), &m)
	return m
}
func array(v any) []any { a, _ := v.([]any); return a }
func backendRows(m map[string]any) []map[string]any {
	out := []map[string]any{}
	for _, v := range array(m["backends"]) {
		b, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		out = append(out, b)
	}
	return out
}

var internalNetworks = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")
var reservedNetworks = prefixes("0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "2002::/16", "3fff::/20")

func prefixes(values ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, v := range values {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}
func ipNetwork(value string) driver.Value {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return nil
	}
	ip = ip.Unmap()
	for _, p := range internalNetworks {
		if p.Contains(ip) {
			return "internal"
		}
	}
	for _, p := range reservedNetworks {
		if p.Contains(ip) {
			return nil
		}
	}
	if ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return nil
	}
	return "external"
}
func networkAddresses(kind, key string, data map[string]any) string {
	seen := map[string]bool{}
	add := func(v any) {
		if v != nil {
			seen[sqlText(v)] = true
		}
	}
	switch kind {
	case "ip":
		add(key)
	case "endpoint", "service":
		add(data["ip"])
		host, _, err := net.SplitHostPort(key)
		if err == nil {
			add(host)
		}
	case "tls":
		add(data["ip"])
	case "domain", "dns":
		for _, field := range []string{"a", "aaaa"} {
			for _, v := range array(data[field]) {
				add(v)
			}
		}
	case "web":
		for _, b := range backendRows(data) {
			add(b["ip"])
		}
	case "risk":
		e, _ := data["evidence"].(map[string]any)
		for _, v := range array(e["dns"]) {
			d, _ := v.(map[string]any)
			for _, ip := range array(d["ips"]) {
				add(ip)
			}
		}
	}
	out := []string{}
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	raw, _ := json.Marshal(out)
	return string(raw)
}

var urlPattern = regexp.MustCompile(`(?i)^(https?)://([a-z0-9.-]+|\[[0-9a-f:]+\])(:[0-9]{1,5})?(/[^?#\s]*)?(\?[^#\s]*)?$`)

func urlIdentity(value string) string {
	p := urlPattern.FindStringSubmatch(value)
	if p == nil {
		return ""
	}
	scheme, host, port, path := strings.ToLower(p[1]), strings.ToLower(p[2]), p[3], p[4]
	if port != "" {
		n, err := strconv.Atoi(port[1:])
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	if scheme == "http" && port == ":80" || scheme == "https" && port == ":443" {
		port = ""
	}
	if path == "/" {
		path = ""
	}
	return scheme + "://" + host + port + path + p[5]
}
func redirectTarget(key string, data map[string]any, upgradeOnly bool) string {
	source := urlIdentity(key)
	backends := backendRows(data)
	if source == "" || len(backends) == 0 {
		return ""
	}
	target := urlIdentity(sqlText(backends[0]["location"]))
	if target == "" {
		return ""
	}
	for _, b := range backends {
		if sqlText(b["status_code"]) != "301" || urlIdentity(sqlText(b["location"])) != target {
			return ""
		}
	}
	if strings.HasPrefix(source, "http://") && target == urlIdentity("https://"+strings.TrimPrefix(source, "http://")) {
		return target
	}
	if upgradeOnly {
		return ""
	}
	parts := strings.SplitN(source, "://", 2)
	if strings.HasPrefix(parts[1], "www.") {
		return ""
	}
	if target == urlIdentity(parts[0]+"://www."+parts[1]) || parts[0] == "http" && target == urlIdentity("https://www."+parts[1]) {
		return target
	}
	return ""
}
func terminal(data map[string]any) bool {
	backends := backendRows(data)
	if len(backends) == 0 {
		return false
	}
	for _, b := range backends {
		status := sqlText(b["status_code"])
		if len(status) != 3 || !strings.ContainsRune("245", rune(status[0])) {
			return false
		}
		if _, err := strconv.Atoi(status); err != nil {
			return false
		}
	}
	return true
}
func backendsObserved(source, target map[string]any) bool {
	if !terminal(target) {
		return false
	}
	src := backendRows(source)
	if len(src) == 0 {
		return false
	}
	ips := map[string]bool{}
	for _, b := range backendRows(target) {
		ips[sqlText(b["ip"])] = true
	}
	for _, b := range src {
		ip := sqlText(b["ip"])
		if ip == "" || !ips[ip] {
			return false
		}
	}
	return true
}
