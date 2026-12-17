package store

import (
	"context"
	"fmt"
	"sync"
	"time"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/semaphore"
)

var localPortBudget = semaphore.NewWeighted(core.PortConcurrencyLimit)

// PortLease holds session advisory locks on a dedicated connection. Session death
// releases the budget; no TTL can expire while a healthy long scan is running.
// A lost connection cancels the subprocess context as well.
type PortLease struct {
	release func()
	Slots   int
	Context context.Context
	conn    *pgx.Conn
	cancel  context.CancelFunc
	done    chan struct{}
	once    sync.Once
}

func (l *PortLease) Release() {
	l.once.Do(func() {
		if l.release != nil {
			l.cancel()
			l.release()
			return
		}
		l.cancel()
		<-l.done
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// Never return a session with advisory locks to the application pool.
		_ = l.conn.Close(ctx)
	})
}

func (s *Store) AcquirePortSlots(ctx context.Context, requested int) (*PortLease, error) {
	if requested < 1 || requested > core.PortConcurrencyLimit {
		return nil, fmt.Errorf("port concurrency must be 1–%d", core.PortConcurrencyLimit)
	}
	if s.Local != nil {
		if err := localPortBudget.Acquire(ctx, int64(requested)); err != nil {
			return nil, err
		}
		c, cancel := context.WithCancel(ctx)
		return &PortLease{Slots: requested, Context: c, cancel: cancel, release: func() { localPortBudget.Release(int64(requested)) }}, nil
	}
	// This connection does not occupy a pooled query slot during the scan or
	// while queued. Reuse it while waiting rather than reconnecting every tick.
	conn, err := pgx.ConnectConfig(ctx, s.DB.Config().ConnConfig.Copy())
	if err != nil {
		return nil, err
	}
	leased := false
	defer func() {
		if !leased {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = conn.Close(closeCtx)
		}
	}()
	for {
		var slots int
		// One namespace per deployment schema, shared across projects and Workers.
		// Concurrent allocators may win only part of their request; the command
		// uses exactly the number of locks actually acquired, never the request.
		err = conn.QueryRow(ctx, `WITH namespace AS MATERIALIZED (
		 SELECT hashtext(current_schema() || ':easm-port-probes-v1') AS key
		), candidates AS MATERIALIZED (
		 SELECT n.key, i FROM namespace n CROSS JOIN generate_series(1,$1::int) i
		 WHERE NOT EXISTS (SELECT 1 FROM pg_locks l WHERE l.locktype='advisory'
		  AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
		  AND l.classid=(n.key::bigint & 4294967295)::oid AND l.objid=i::oid AND l.objsubid=2 AND l.granted)
		 ORDER BY i LIMIT $2
		) SELECT count(*) FILTER (WHERE pg_try_advisory_lock(key,i)) FROM candidates`, core.PortConcurrencyLimit, requested).Scan(&slots)
		if err == nil && slots > 0 {
			leased = true
			leaseCtx, cancel := context.WithCancel(ctx)
			l := &PortLease{Slots: slots, Context: leaseCtx, conn: conn, cancel: cancel, done: make(chan struct{})}
			go func() {
				defer close(l.done)
				tick := time.NewTicker(time.Second)
				defer tick.Stop()
				for {
					select {
					case <-leaseCtx.Done():
						return
					case <-tick.C:
						check, stop := context.WithTimeout(leaseCtx, 2*time.Second)
						err := conn.Ping(check)
						stop()
						if err != nil {
							cancel()
							return
						}
					}
				}
			}()
			return l, nil
		}
		if err != nil {
			return nil, err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
