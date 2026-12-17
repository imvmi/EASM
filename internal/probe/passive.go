package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type PassiveOptions struct {
	Sources     []string      `json:"sources"`
	Excluded    []string      `json:"excluded"`
	Rate        int           `json:"rate"`
	Concurrency int           `json:"concurrency"`
	Timeout     time.Duration `json:"timeout"`
}
type PassiveObservation struct {
	Source string `json:"source"`
	Host   string `json:"host,omitempty"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}
type PassiveScanner interface {
	Scan(context.Context, string, PassiveOptions, func(PassiveObservation) error) error
}
type NativePassive struct{}

// Subfinder's registry contains mutable singleton source instances. Construct
// fresh instances for each EASM scan to isolate counters, credentials and state;
// do not call its CLI runner (global logging, home-directory config and exit).
func passiveSources(opts PassiveOptions) ([]subscraping.Source, error) {
	names := opts.Sources
	if len(names) == 0 {
		for name, source := range passive.NameSourceMap {
			if source.IsDefault() {
				names = append(names, name)
			}
		}
	}
	excluded := map[string]bool{}
	for _, name := range opts.Excluded {
		excluded[name] = true
	}
	seen := map[string]bool{}
	sources := []subscraping.Source{}
	for _, name := range names {
		original, ok := passive.NameSourceMap[name]
		if !ok {
			return nil, fmt.Errorf("unknown passive source %q", name)
		}
		if excluded[name] || seen[name] {
			continue
		}
		seen[name] = true
		typ := reflect.TypeOf(original)
		if typ.Kind() != reflect.Pointer {
			return nil, fmt.Errorf("unsupported source constructor %q", name)
		}
		source, ok := reflect.New(typ.Elem()).Interface().(subscraping.Source)
		if !ok {
			return nil, fmt.Errorf("invalid source constructor %q", name)
		}
		sources = append(sources, source)
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Name() < sources[j].Name() })
	return sources, nil
}

func (NativePassive) Scan(ctx context.Context, root string, opts PassiveOptions, emit func(PassiveObservation) error) error {
	if opts.Rate < 1 || opts.Concurrency < 1 || opts.Timeout <= 0 || emit == nil {
		return fmt.Errorf("invalid passive options")
	}
	sources, err := passiveSources(opts)
	if err != nil {
		return err
	}
	return scanPassiveSources(ctx, root, opts, sources, emit)
}

func scanPassiveSources(parent context.Context, root string, opts PassiveOptions, sources []subscraping.Source, emit func(PassiveObservation) error) error {
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()
	jobs := make(chan subscraping.Source)
	results := make(chan PassiveObservation, max(1, opts.Concurrency))
	var wg sync.WaitGroup
	for i := 0; i < min(opts.Concurrency, len(sources)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for source := range jobs {
				if ctx.Err() != nil {
					return
				}
				name := strings.ToLower(source.Name())
				if source.NeedsKey() {
					results <- PassiveObservation{Source: name, Status: "unconfigured", Error: "source requires API credentials"}
					continue
				}
				limiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{Key: source.Name(), MaxCount: uint(opts.Rate), Duration: time.Second})
				if err != nil {
					results <- PassiveObservation{Source: name, Status: "error", Error: err.Error()}
					continue
				}
				session, err := subscraping.NewSession(root, "", limiter, 20)
				if err != nil {
					limiter.Stop()
					results <- PassiveObservation{Source: name, Status: "error", Error: err.Error()}
					continue
				}
				// Replace the library's legacy Dial callback so cancellation terminates
				// DNS resolution and connection establishment as well as HTTP reads.
				transport := session.Client.Transport.(*http.Transport)
				transport.Dial = nil
				transport.DialContext = (&net.Dialer{Timeout: 20 * time.Second}).DialContext
				sourceCtx := context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
				count, failures := 0, 0
				for result := range source.Run(sourceCtx, root, session) {
					observation := PassiveObservation{Source: name, Host: result.Value, Status: "result"}
					if result.Type == subscraping.Error {
						failures++
						observation.Status = "error"
						if result.Error != nil {
							observation.Error = result.Error.Error()
						}
					} else {
						count++
					}
					// Drain source channels after cancellation as source implementations
					// may use unconditional sends. All owned goroutines are joined.
					select {
					case results <- observation:
					case <-ctx.Done():
					}
				}
				session.Close()
				status := "no_results"
				if count > 0 {
					status = "returned_results"
				}
				if failures > 0 {
					status = "failed"
				}
				if ctx.Err() != nil {
					status = "cancelled"
				}
				results <- PassiveObservation{Source: name, Status: status}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(jobs)
		for _, source := range sources {
			select {
			case jobs <- source:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var emitErr error
	failures := 0
	for result := range results {
		if result.Status == "error" {
			failures++
		}
		if emitErr == nil {
			emitErr = emit(result)
			if emitErr != nil {
				cancel()
			}
		}
	}
	var err error
	if failures > 0 {
		err = fmt.Errorf("passive providers reported %d errors; inspect source evidence", failures)
	}
	return errors.Join(err, emitErr, ctx.Err())
}
