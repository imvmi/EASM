# Embedded resources and engine provenance

The executable embeds these notices and the resource manifest. Module versions
and checksums are recorded in `go.mod` / `go.sum` and Go build information.

* **DictionaryHouse/Subdomain_List**: original resource hash is in
  `manifest.json`; license in `license/DictionaryHouse-LICENSE`. The dictionary is
  normalized when imported into the database.
* **Nmap port frequencies**: selected top 1000 TCP ports are built into
  `internal/core/scan_defaults.go`; source commit and
  checksums in `manifest.json`. Nmap Public Source License 0.95, reproduced in
  `license/Nmap-LICENSE`. Nmap: <https://nmap.org/>.
* **WappalyzerGo v0.2.96**: Go engine and bundled web fingerprints from
  <https://github.com/projectdiscovery/wappalyzergo>. MIT notice reproduced in
  `license/ProjectDiscovery-LICENSE`.
* **Subfinder v2.6.8**: source-provider library from
  <https://github.com/projectdiscovery/subfinder>. MIT notice reproduced in
  `license/ProjectDiscovery-LICENSE`. No provider credentials are embedded.
* **SQLite**: pure-Go `modernc.org/sqlite` v1.53.0 and its Go dependencies;
  dependency license texts remain in their module sources. SQLite itself is
  public domain. Other Go/frontend dependencies retain their upstream notices.

Nmap resource licensing: <https://nmap.org/npsl/>.
