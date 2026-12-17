// Package tune finds the first strategy that makes all probe hosts reachable.
package tune

import (
	"context"
	"time"

	"dsk/internal/desync"
)

// Runner starts the bypass with s; stop must undo it completely.
type Runner func(ctx context.Context, s desync.Strategy) (stop func(), err error)

// Checker reports whether every probe host is reachable.
type Checker func(ctx context.Context) bool

// settleDelay lets the engine install its filters before checking.
var settleDelay = time.Second

// Find tries presets in order; only one runner is active at any time.
func Find(ctx context.Context, presets []desync.Strategy, run Runner, check Checker) (desync.Strategy, bool) {
	for _, s := range presets {
		if ctx.Err() != nil {
			return desync.Strategy{}, false
		}
		stop, err := run(ctx, s)
		if err != nil {
			continue
		}
		ok := false
		select {
		case <-ctx.Done():
		case <-time.After(settleDelay):
			ok = check(ctx)
		}
		stop()
		if ok {
			return s, true
		}
	}
	return desync.Strategy{}, false
}
