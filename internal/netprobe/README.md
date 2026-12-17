# Extracted NetProbe engine library

This directory contains generated, database-independent engine sources and
embedded service-probe data from the supplied NetProbe checkout. It includes
TCP Connect, service detection, reference-rule parsing and network budgets.
The NetProbe API, scheduler, storage, libpcap and CGO are not imported.

Regenerate from the source checkout using:

```sh
go run ./scripts/syncnetprobe -source /path/to/NetProbe
```

`sources.json` records the original and generated SHA-256 of every source and
asset. Imports are namespaced under `easm/internal/netprobe`; service detectors
use one immutable compiled rule set via `shared.go`. `connect.go` exposes the
original Connect scanner with an EASM-granted socket budget. The inherited
Connect engine also caps its internal live workers at 600, so the effective
limit is the lower of 600 and the granted budget.

The source checkout supplied for this integration has no root LICENSE file;
this extraction does not assign it a new license. Rule provenance is retained
in the embedded Nmap rule pack. Existing Nmap resource notices are in
`resources/THIRD_PARTY.md`. Dependency versions and their licenses are recorded by
Go modules and the resource manifest.
