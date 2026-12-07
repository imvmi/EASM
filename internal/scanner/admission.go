package scanner

import (
	"context"
	"fmt"
	"sync"

	"easm/internal/core"
)

// Admission reserves one actual process slot before a database claim. A claimed
// tool stage can always make progress; additional children share the remaining
// slots normally. Owned by one dispatcher until Select, then one execution.
type Admission struct {
	s         *Scanner
	reserved  map[string]chan struct{}
	stage     string
	selected  bool
	once      sync.Once
	stages    map[string]bool
	stageOnce sync.Once
}

func (s *Scanner) reserveStage(kind string) bool {
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	if s.stageActive == nil {
		s.stageActive = map[string]int{}
	}
	if s.stageActive[kind] >= positive(s.StageConcurrency.Limit(kind), 16) {
		return false
	}
	s.stageActive[kind]++
	return true
}

func (s *Scanner) releaseStage(kind string) {
	s.stageMu.Lock()
	defer s.stageMu.Unlock()
	s.stageActive[kind]--
}

func (s *Scanner) ReserveAdmission() *Admission {
	a := &Admission{s: s, reserved: make(map[string]chan struct{}), stages: map[string]bool{}}
	for _, kind := range core.ResourceStages {
		if s.reserveStage(kind) {
			a.stages[kind] = true
		}
	}
	for _, kind := range []string{"services", "tls"} {
		slots := s.slots(kind)
		select {
		case slots <- struct{}{}:
			a.reserved[kind] = slots
		default:
		}
	}
	return a
}

func (a *Admission) BlockedStages() []string {
	blocked := []string{}
	for _, kind := range core.ResourceStages {
		if !a.stages[kind] || ((kind == "services" || kind == "tls") && a.reserved[kind] == nil) {
			blocked = append(blocked, kind)
		}
	}
	return blocked
}

// Select returns unused tool reservations immediately after the claim.
func (a *Admission) Select(stage string) error {
	if a.selected {
		return fmt.Errorf("admission already selected")
	}
	kind := core.BaseStage(stage)
	if !a.stages[kind] {
		return fmt.Errorf("no stage capacity for %s", stage)
	}
	if (kind == "services" || kind == "tls") && a.reserved[kind] == nil {
		return fmt.Errorf("no admission capacity for %s", stage)
	}
	a.stage, a.selected = stage, true
	for other := range a.stages {
		if other != kind {
			a.s.releaseStage(other)
			delete(a.stages, other)
		}
	}
	for tool, slots := range a.reserved {
		if tool != kind {
			<-slots
			delete(a.reserved, tool)
		}
	}
	return nil
}

func (a *Admission) Release() {
	a.ReleaseTools()
	a.stageOnce.Do(func() {
		for kind := range a.stages {
			a.s.releaseStage(kind)
		}
	})
}

// Tool permits can be returned before siblings join; the stage quota remains
// owned until the entire stage has completed.
func (a *Admission) ReleaseTools() {
	a.once.Do(func() {
		for _, slots := range a.reserved {
			<-slots
		}
	})
}

type admissionKey struct{}

func (a *Admission) Execute(ctx context.Context, j core.Job) (core.Result, error) {
	defer a.Release()
	if !a.selected || a.stage != j.Stage {
		return core.Result{}, fmt.Errorf("admission does not match job stage")
	}
	return a.s.Execute(context.WithValue(ctx, admissionKey{}, a), j)
}

func (s *Scanner) admission(ctx context.Context, kind string) *Admission {
	a, ok := ctx.Value(admissionKey{}).(*Admission)
	if ok && a.s == s && a.selected && a.reserved[kind] != nil {
		return a
	}
	return nil
}
