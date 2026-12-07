package core

import "fmt"

// ExecutionResources are shared by all jobs within each Worker process.
type ExecutionResources struct {
	StageConcurrency    StageConcurrency `json:"stage_concurrency"`
	Workers             int              `json:"workers"`
	NmapProcesses       int              `json:"nmap_processes"`
	TLSProcesses        int              `json:"tls_processes"`
	ScreenshotProcesses int              `json:"screenshot_processes"`
}

// First-round and feedback stages share the same per-process quota.
type StageConcurrency struct {
	Passive    int `json:"passive"`
	Bruteforce int `json:"bruteforce"`
	DNS        int `json:"dns"`
	Ports      int `json:"ports"`
	Services   int `json:"services"`
	Web        int `json:"web"`
	TLS        int `json:"tls"`
	Risk       int `json:"risk"`
}

var ResourceStages = []string{"passive", "bruteforce", "dns", "ports", "services", "web", "tls", "risk"}

func DefaultStageConcurrency(limit int) StageConcurrency {
	return StageConcurrency{limit, limit, limit, limit, limit, limit, limit, limit}
}

func (c StageConcurrency) Limit(stage string) int {
	switch BaseStage(stage) {
	case "passive":
		return c.Passive
	case "bruteforce":
		return c.Bruteforce
	case "dns":
		return c.DNS
	case "ports":
		return c.Ports
	case "services":
		return c.Services
	case "web":
		return c.Web
	case "tls":
		return c.TLS
	case "risk":
		return c.Risk
	}
	return 0
}

func (c StageConcurrency) Validate() error {
	for _, stage := range ResourceStages {
		if n := c.Limit(stage); n < 1 || n > 16 {
			return fmt.Errorf("%s 阶段并发须为 1–16", stage)
		}
	}
	return nil
}

func DefaultExecutionResources() ExecutionResources {
	return ExecutionResources{Workers: 4, NmapProcesses: 4, TLSProcesses: 8, ScreenshotProcesses: 1, StageConcurrency: DefaultStageConcurrency(4)}
}

func (c ExecutionResources) Validate() error {
	if c.Workers < 1 || c.Workers > 16 || c.NmapProcesses < 1 || c.NmapProcesses > 32 || c.TLSProcesses < 1 || c.TLSProcesses > 64 || c.ScreenshotProcesses < 1 || c.ScreenshotProcesses > 8 {
		return fmt.Errorf("阶段任务并发须为 1–16，Nmap 子进程须为 1–32，TLS 子进程须为 1–64，截图浏览器并发须为 1–8")
	}
	return c.StageConcurrency.Validate()
}
