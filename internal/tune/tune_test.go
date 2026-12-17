package tune

import (
	"context"
	"testing"

	"dsk/internal/desync"
)

func init() { settleDelay = 0 }

type recorder struct {
	runs, stops, open int
}

func (r *recorder) runner() Runner {
	return func(ctx context.Context, s desync.Strategy) (func(), error) {
		r.runs++
		r.open++
		return func() { r.stops++; r.open-- }, nil
	}
}

func TestFind_ReturnsFirstWorking(t *testing.T) {
	var rec recorder
	calls := 0
	check := func(context.Context) bool {
		calls++
		if rec.open != 1 {
			t.Fatalf("open runners during check = %d", rec.open)
		}
		return calls == 3
	}
	s, ok := Find(context.Background(), desync.Presets, rec.runner(), check)
	if !ok || s.Name != desync.Presets[2].Name || rec.runs != 3 || rec.stops != 3 {
		t.Fatalf("got %s %v runs %d stops %d", s.Name, ok, rec.runs, rec.stops)
	}
}

func TestFind_NoneWorks(t *testing.T) {
	var rec recorder
	_, ok := Find(context.Background(), desync.Presets, rec.runner(), func(context.Context) bool { return false })
	if ok || rec.runs != len(desync.Presets) || rec.stops != rec.runs {
		t.Fatalf("ok %v runs %d stops %d", ok, rec.runs, rec.stops)
	}
}

func TestFind_ContextCancel(t *testing.T) {
	var rec recorder
	ctx, cancel := context.WithCancel(context.Background())
	check := func(context.Context) bool { cancel(); return false }
	_, ok := Find(ctx, desync.Presets, rec.runner(), check)
	if ok || rec.runs != 1 || rec.open != 0 {
		t.Fatalf("ok %v runs %d open %d", ok, rec.runs, rec.open)
	}
}
