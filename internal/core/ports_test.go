package core

import "testing"

func TestPortPolicyDefaultsAndLimits(t *testing.T) {
	p := DefaultPolicy()
	p.PortScanMode, p.PortRate, p.PortConcurrency = "", 0, 0
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	if p.EffectivePortScanMode() != "connect" || p.EffectivePortRate() != 100 {
		t.Fatal("legacy Top 1000 defaults changed")
	}
	p.Ports = "all"
	if p.EffectivePortScanMode() != "syn" || p.EffectivePortRate() != 1000 || p.EffectivePortConcurrency() != 500 {
		t.Fatal("missing full-scan defaults")
	}
	p.PortConcurrency = 2000
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.PortConcurrency = 2001
	if p.Validate() == nil {
		t.Fatal("accepted concurrency above global budget")
	}
	p.PortConcurrency = 500
	p.PortScanMode = "unknown"
	if p.Validate() == nil {
		t.Fatal("accepted invalid scan mode")
	}
}
