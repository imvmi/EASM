package testutil

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"easm/internal/probe"
)

// RecordedTLS adapts historical shell fixtures to the typed TLS engine contract.
// It is used only by tests; production always selects the native Go engine.
type RecordedTLS struct{}

func (RecordedTLS) Scan(ctx context.Context, targets []probe.TLSTarget, _ probe.TLSOptions, emit func(probe.TLSObservation) error) error {
	if len(targets) == 0 {
		return nil
	}
	dir, err := os.MkdirTemp("", "easm-tls-fixture-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var endpoints []string
	for _, target := range targets {
		endpoints = append(endpoints, net.JoinHostPort(target.IP, target.Port))
	}
	input := filepath.Join(dir, "targets")
	if err := os.WriteFile(input, []byte(strings.Join(endpoints, "\n")+"\n"), 0600); err != nil {
		return err
	}
	raw, err := exec.CommandContext(ctx, "tlsx", "-l", input, "-sni", targets[0].ServerName).Output()
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	for {
		// Old fixtures used both JSON strings and numbers for the port.
		var m map[string]json.RawMessage
		if err := decoder.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if port := m["port"]; len(port) > 0 && port[0] != '"' {
			m["port"], _ = json.Marshal(string(port))
		}
		raw, _ := json.Marshal(m)
		var result probe.TLSObservation
		if err := json.Unmarshal(raw, &result); err != nil {
			return err
		}
		result.Status, result.ServerName = "success", targets[0].ServerName
		if err := emit(result); err != nil {
			return err
		}
	}
}
