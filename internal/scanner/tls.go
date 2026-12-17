package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"easm/internal/probe"
)

// runTLS keeps replayable raw evidence while calling a typed in-process engine.
func (x *execution) runTLS(ctx context.Context, host string, endpoints []string) (path string, err error) {
	targets := make([]probe.TLSTarget, 0, len(endpoints))
	for _, endpoint := range endpoints {
		ip, port, e := net.SplitHostPort(endpoint)
		if e != nil {
			return "", e
		}
		targets = append(targets, probe.TLSTarget{IP: ip, Port: port, ServerName: host})
	}
	opts := probe.TLSOptions{Concurrency: max(1, x.j.Policy.Concurrency), Rate: max(1, x.j.Policy.Rate), Timeout: 5 * time.Second}
	prefix := fmt.Sprintf("%s%03d-native-tls", x.r.Prefix, len(x.r.Logs))
	path = filepath.Join(x.r.Dir, prefix+".stdout")
	out, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	start := time.Now()
	log := CommandLog{Tool: "native-tls", Engine: "go", Version: "tls-v1/" + runtime.Version(), Stdout: filepath.Base(path), Parameters: map[string]any{"targets": targets, "options": opts}}
	defer func() {
		err = errors.Join(err, out.Close())
		log.Duration = time.Since(start).Seconds()
		if err != nil {
			log.Exit, log.Error = -1, err.Error()
		}
		x.r.Logs = append(x.r.Logs, log)
		err = errors.Join(err, x.r.Save())
	}()
	engine := x.s.TLSProbe
	if engine == nil {
		engine = probe.NativeTLS{}
	}
	encoder := json.NewEncoder(out)
	var incomplete []error
	err = engine.Scan(ctx, targets, opts, func(observation probe.TLSObservation) error {
		if observation.Status == "timeout" || observation.Status == "connect_error" {
			incomplete = append(incomplete, fmt.Errorf("TLS %s:%s: %s", observation.IP, observation.Port, observation.Error))
		}
		return encoder.Encode(observation)
	})
	return path, errors.Join(err, errors.Join(incomplete...))
}
