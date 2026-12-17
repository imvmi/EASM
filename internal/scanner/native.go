package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// nativeEvidence serializes engine evidence before it can become reusable.
// Callbacks run in the collecting goroutine, never in network worker goroutines.
func (x *execution) nativeEvidence(tool, version string, parameters map[string]any, run func(*json.Encoder) error) (err error) {
	prefix := fmt.Sprintf("%s%03d-%s", x.r.Prefix, len(x.r.Logs), tool)
	out, err := os.OpenFile(filepath.Join(x.r.Dir, prefix+".stdout"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	start := time.Now()
	completed := len(x.result.Completed)
	log := CommandLog{Tool: tool, Engine: "go", Version: version + "/" + runtime.Version(), Stdout: prefix + ".stdout", Parameters: parameters}
	defer func() {
		err = errors.Join(err, out.Close())
		log.Duration = time.Since(start).Seconds()
		if err != nil {
			log.Exit = -1
			log.Error = err.Error()
		}
		x.r.Logs = append(x.r.Logs, log)
		err = errors.Join(err, x.r.Save())
		if err != nil {
			x.result.Completed = x.result.Completed[:completed]
		}
	}()
	return run(json.NewEncoder(out))
}
