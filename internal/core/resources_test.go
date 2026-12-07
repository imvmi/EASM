package core

import "testing"

func TestStageConcurrencyValidation(t *testing.T) {
	c := ExecutionResources{Workers: 3, NmapProcesses: 4, TLSProcesses: 8, ScreenshotProcesses: 1, StageConcurrency: DefaultStageConcurrency(3)}
	for _, kind := range ResourceStages {
		if c.StageConcurrency.Limit(kind) != 3 || c.StageConcurrency.Limit(kind+"-feedback") != 3 {
			t.Fatal("stage quota differs", kind, c)
		}
	}
	c.StageConcurrency.Ports = 1
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.StageConcurrency.DNS = 0
	if c.Validate() == nil {
		t.Fatal("partial stage configuration accepted")
	}
	c.StageConcurrency.DNS = 17
	if c.Validate() == nil {
		t.Fatal("unbounded stage concurrency accepted")
	}
}
