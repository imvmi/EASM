package portscanengine

import (
	"context"
	"fmt"
	"time"

	"easm/internal/netprobe/engine/networkbudget"
	"easm/internal/netprobe/engine/ratelimiter"
)

// NewConnect adapts the NetProbe Connect engine to EASM's granted concurrency
// quota. Rate limits connection starts independently of simultaneous sockets.
func NewConnect(ctx context.Context, rate, concurrency int, timeout time.Duration) (*FullConTCPScanner, error) {
	if rate < 1 || concurrency < 1 || timeout <= 0 {
		return nil, fmt.Errorf("invalid Connect options")
	}
	s, err := newFullConTCPScannerWithLimiter(ctx, rate, ratelimiter.New(rate), networkbudget.New(concurrency))
	if err == nil {
		s.timeout = timeout
	}
	return s, err
}

func nonNilContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}
func selectPortLimiter(shared *ratelimiter.Limiter, rate int) *ratelimiter.Limiter {
	if shared != nil {
		return shared
	}
	return ratelimiter.New(rate)
}
