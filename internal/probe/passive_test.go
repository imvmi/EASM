package probe

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type fixtureSource struct {
	name string
	slow bool
}

func (s *fixtureSource) Name() string                       { return s.name }
func (s *fixtureSource) IsDefault() bool                    { return true }
func (s *fixtureSource) HasRecursiveSupport() bool          { return true }
func (s *fixtureSource) NeedsKey() bool                     { return false }
func (s *fixtureSource) AddApiKeys([]string)                {}
func (s *fixtureSource) Statistics() subscraping.Statistics { return subscraping.Statistics{} }
func (s *fixtureSource) Run(ctx context.Context, root string, session *subscraping.Session) <-chan subscraping.Result {
	ch := make(chan subscraping.Result)
	go func() {
		defer close(ch)
		if s.slow {
			<-ctx.Done()
			ch <- subscraping.Result{Type: subscraping.Error, Source: s.name, Error: ctx.Err()}
			return
		}
		ch <- subscraping.Result{Source: s.name, Value: "www." + root}
		ch <- subscraping.Result{Type: subscraping.Error, Source: s.name, Error: errors.New("provider 429")}
	}()
	return ch
}

func TestPassiveSourcesIsolateStateAndReportErrors(t *testing.T) {
	t.Setenv("PATH", "")
	opts := PassiveOptions{Sources: []string{"crtsh", "alienvault"}, Rate: 10, Concurrency: 2, Timeout: time.Second}
	a, err := passiveSources(opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := passiveSources(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 2 || a[0] == b[0] || a[1] == b[1] {
		t.Fatal("source instances shared between scans")
	}
	if _, err := passiveSources(PassiveOptions{Sources: []string{"unknown-source"}}); err == nil {
		t.Fatal("unknown source silently accepted")
	}
	got := []PassiveObservation{}
	err = scanPassiveSources(context.Background(), "example.test", opts, []subscraping.Source{&fixtureSource{name: "fixture"}}, func(r PassiveObservation) error { got = append(got, r); return nil })
	if err == nil || len(got) != 3 || got[0].Host != "www.example.test" || got[1].Error != "provider 429" || got[2].Status != "failed" {
		t.Fatal(got, err)
	}
}

func TestPassiveCancellationDrainsProviderAndJoins(t *testing.T) {
	opts := PassiveOptions{Rate: 10, Concurrency: 1, Timeout: 30 * time.Millisecond}
	err := scanPassiveSources(context.Background(), "example.test", opts, []subscraping.Source{&fixtureSource{name: "slow", slow: true}}, func(PassiveObservation) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
