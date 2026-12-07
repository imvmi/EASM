package core

// Dependencies are persisted per scan so retries retain their original graph.
var Dependencies = map[string][]string{
	"passive": {}, "bruteforce": {},
	"dns":      {"passive", "bruteforce"},
	"ports":    {"dns"},
	"services": {"ports"}, "web": {"ports"}, "tls": {"ports"},
	// Feedback can start as soon as its own first-round inputs are final.
	// Each probe waits for its matching first round before reusing completions.
	"dns-feedback":      {"dns", "tls"},
	"ports-feedback":    {"ports", "dns-feedback"},
	"services-feedback": {"services", "ports-feedback"},
	"web-feedback":      {"web", "ports-feedback"},
	"tls-feedback":      {"tls", "ports-feedback"},
	"risk":              {"dns"},
	"risk-feedback":     {"risk", "dns-feedback"},
}

// InputStages prevents concurrent siblings, subsequent rounds, and stale retries
// from changing the target snapshot of a running stage.
func InputStages(stage, kind string) []string {
	feedback := stage != BaseStage(stage)
	switch kind {
	case "domain":
		if feedback {
			return []string{"passive", "bruteforce", "tls"}
		}
		return []string{"passive", "bruteforce"}
	case "dns":
		if feedback {
			return []string{"dns", "dns-feedback"}
		}
		return []string{"dns"}
	case "endpoint":
		if feedback {
			return []string{"ports", "ports-feedback"}
		}
		return []string{"ports"}
	}
	return []string{}
}
