package core

// PortConcurrencyLimit is shared by all port-discovery processes, across Workers.
// It is a concurrent probe budget, not a packets-per-second limit.
const PortConcurrencyLimit = 2000

func (p Policy) EffectivePortScanMode() string {
	if p.PortScanMode == "syn" || p.PortScanMode == "connect" {
		return p.PortScanMode
	}
	if p.Ports == "all" {
		return "syn"
	}
	return "connect"
}

func (p Policy) EffectivePortRate() int {
	if p.PortRate > 0 {
		return p.PortRate
	}
	// Existing Top 1000 policies retain their rate; full scans get the SYN default.
	if p.Ports != "all" && p.Rate > 0 {
		return p.Rate
	}
	return 1000
}

func (p Policy) EffectivePortConcurrency() int {
	if p.PortConcurrency > 0 {
		return min(p.PortConcurrency, PortConcurrencyLimit)
	}
	return 500
}
