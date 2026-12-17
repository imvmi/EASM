package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type CommandLog struct {
	Engine           string         `json:"engine,omitempty"`
	Parameters       map[string]any `json:"parameters,omitempty"`
	ScanMode         string         `json:"scan_mode,omitempty"`
	ProbeConcurrency int            `json:"probe_concurrency,omitempty"`
	ProbeGlobalLimit int            `json:"probe_global_limit,omitempty"`
	FallbackReason   string         `json:"fallback_reason,omitempty"`
	Cached           bool           `json:"cached,omitempty"`
	Tool             string         `json:"tool"`
	Args             []string       `json:"args"`
	Version          string         `json:"version"`
	Exit             int            `json:"exit"`
	Duration         float64        `json:"seconds"`
	Stdout           string         `json:"stdout"`
	Stderr           string         `json:"stderr"`
	Error            string         `json:"error,omitempty"`
}
type Runner struct {
	Dir    string
	Prefix string
	Logs   []CommandLog
}

var versionCache sync.Map

func toolVersion(ctx context.Context, tool string) string {
	if v, ok := versionCache.Load(tool); ok {
		return v.(string)
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	flag := "-version"
	if tool == "nmap" {
		flag = "--version"
	}
	b, e := exec.CommandContext(cctx, tool, flag).CombinedOutput()
	v := strings.TrimSpace(string(b))
	if len(v) > 2000 {
		v = v[:2000]
	}
	if e != nil {
		v = fmt.Sprintf("%s (%v)", v, e)
	} else {
		versionCache.Store(tool, v)
	}
	return v
}
func (r *Runner) Run(ctx context.Context, tool string, args ...string) (string, error) {
	index := len(r.Logs)
	prefix := fmt.Sprintf("%s%03d-%s", r.Prefix, index, tool)
	outPath := filepath.Join(r.Dir, prefix+".stdout")
	errPath := filepath.Join(r.Dir, prefix+".stderr")
	out, e := os.Create(outPath)
	if e != nil {
		return "", e
	}
	defer out.Close()
	errout, e := os.Create(errPath)
	if e != nil {
		return "", e
	}
	defer errout.Close()
	log := CommandLog{Tool: tool, Args: args, Version: toolVersion(ctx, tool), Stdout: filepath.Base(outPath), Stderr: filepath.Base(errPath)}
	start := time.Now()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Stdout = out
	cmd.Stderr = errout
	cmd.Dir = r.Dir
	cmd.SysProcAttr = scannerProcessAttributes()
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(e, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = 5 * time.Second
	e = cmd.Run()
	log.Duration = time.Since(start).Seconds()
	if e != nil {
		log.Exit = -1
		var exit *exec.ExitError
		if errors.As(e, &exit) {
			log.Exit = exit.ExitCode()
		}
		log.Error = e.Error()
	}
	r.Logs = append(r.Logs, log)
	if we := r.Save(); we != nil && e == nil {
		e = we
	}
	if e != nil {
		return outPath, fmt.Errorf("%s failed: %w (see %s)", tool, e, filepath.Base(errPath))
	}
	return outPath, nil
}

func (r *Runner) Save() error {
	raw, e := json.MarshalIndent(r.Logs, "", "  ")
	if e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(r.Dir, r.Prefix+"commands.json"), raw, 0600)
}
