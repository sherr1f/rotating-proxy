package reqctx

import (
	"context"
	"sync"
	"testing"
	"time"
)

// T-CTX-01: With/From round-trips the same pointer, and From on a bare
// context returns a non-nil zero Info rather than nil or a panic.
func TestReqctx_WithAndFrom(t *testing.T) {
	t.Run("round_trips_the_same_pointer", func(t *testing.T) {
		start := time.Now()
		in := &Info{
			RequestID:   "01JABCDEF0123456789ABCDEFG",
			ClientHost:  "app.local",
			ClientIP:    "203.0.113.7",
			ClientProto: "https",
			Upstream:    "primary",
			Start:       start,
			ErrorCode:   "bad_gateway",
		}
		in.RoundTripStart.Store(1234)
		in.FirstByte.Store(5678)
		in.BodyLimitExceeded.Store(true)
		in.Hijacked.Store(true)

		out := From(With(context.Background(), in))

		if out != in {
			t.Fatalf("From returned %p, want the stored pointer %p", out, in)
		}
		if out.RequestID != "01JABCDEF0123456789ABCDEFG" ||
			out.ClientHost != "app.local" ||
			out.ClientIP != "203.0.113.7" ||
			out.ClientProto != "https" ||
			out.Upstream != "primary" ||
			out.ErrorCode != "bad_gateway" ||
			!out.Start.Equal(start) {
			t.Errorf("string/time fields did not round-trip: %+v", out)
		}
		if got := out.RoundTripStart.Load(); got != 1234 {
			t.Errorf("RoundTripStart = %d, want 1234", got)
		}
		if got := out.FirstByte.Load(); got != 5678 {
			t.Errorf("FirstByte = %d, want 5678", got)
		}
		if !out.BodyLimitExceeded.Load() {
			t.Error("BodyLimitExceeded = false, want true")
		}
		if !out.Hijacked.Load() {
			t.Error("Hijacked = false, want true")
		}
	})

	t.Run("mutation_through_the_context_is_visible_to_the_holder", func(t *testing.T) {
		in := &Info{}
		ctx := With(context.Background(), in)
		From(ctx).FirstByte.Store(99)
		From(ctx).ErrorCode = "upstream_timeout"

		if got := in.FirstByte.Load(); got != 99 {
			t.Errorf("FirstByte = %d, want 99; the Info was copied, not shared", got)
		}
		if in.ErrorCode != "upstream_timeout" {
			t.Errorf("ErrorCode = %q, want %q", in.ErrorCode, "upstream_timeout")
		}
	})

	t.Run("survives_a_derived_context", func(t *testing.T) {
		in := &Info{RequestID: "abc"}
		ctx, cancel := context.WithCancel(With(context.Background(), in))
		defer cancel()
		ctx = context.WithValue(ctx, struct{ other int }{}, "unrelated")

		if From(ctx) != in {
			t.Error("Info lost across derived contexts")
		}
	})

	t.Run("bare_context_returns_non_nil_zero_info", func(t *testing.T) {
		got := From(context.Background())
		if got == nil {
			t.Fatal("From(context.Background()) = nil; it must never return nil")
		}
		assertZero(t, got)
	})

	t.Run("bare_context_result_is_usable_without_panicking", func(t *testing.T) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic while using the fallback Info: %v", r)
			}
		}()
		i := From(context.Background())
		_ = i.RequestID
		i.RoundTripStart.Store(1)
		i.Hijacked.Store(true)
		_ = i.FirstByte.Load()
	})

	t.Run("fallback_is_a_fresh_value_per_call", func(t *testing.T) {
		// A shared package-level fallback would turn unrelated callers'
		// writes into a data race, so each call must allocate its own.
		a := From(context.Background())
		b := From(context.Background())
		if a == b {
			t.Error("From returned a shared fallback Info; concurrent callers would race on it")
		}
		a.BodyLimitExceeded.Store(true)
		if b.BodyLimitExceeded.Load() {
			t.Error("fallback Info values are aliased")
		}
	})

	t.Run("nil_info_stored_falls_back_to_zero_info", func(t *testing.T) {
		got := From(With(context.Background(), nil))
		if got == nil {
			t.Fatal("From = nil after storing a nil *Info")
		}
		assertZero(t, got)
	})

	t.Run("wrong_type_under_the_key_falls_back", func(t *testing.T) {
		// Nothing outside this package can construct ctxKey{}, but From must
		// still never type-assert its way into a panic.
		ctx := context.WithValue(context.Background(), ctxKey{}, "not an *Info")
		got := From(ctx)
		if got == nil {
			t.Fatal("From = nil for a mistyped value")
		}
		assertZero(t, got)
	})

	t.Run("nil_context_returns_non_nil_zero_info", func(t *testing.T) {
		//nolint:staticcheck // deliberately exercising the never-panic guarantee
		got := From(nil)
		if got == nil {
			t.Fatal("From(nil) = nil; it must never return nil")
		}
		assertZero(t, got)
	})
}

// assertZero checks that i is the zero Info. It reads field by field because
// Info contains atomics and must never be copied or compared by value.
func assertZero(t *testing.T, i *Info) {
	t.Helper()
	if i.RequestID != "" || i.ClientHost != "" || i.ClientIP != "" ||
		i.ClientProto != "" || i.Upstream != "" || i.ErrorCode != "" {
		t.Errorf("string fields not zero: id=%q host=%q ip=%q proto=%q upstream=%q errcode=%q",
			i.RequestID, i.ClientHost, i.ClientIP, i.ClientProto, i.Upstream, i.ErrorCode)
	}
	if !i.Start.IsZero() {
		t.Errorf("Start = %v, want the zero time", i.Start)
	}
	if got := i.RoundTripStart.Load(); got != 0 {
		t.Errorf("RoundTripStart = %d, want 0", got)
	}
	if got := i.FirstByte.Load(); got != 0 {
		t.Errorf("FirstByte = %d, want 0", got)
	}
	if i.BodyLimitExceeded.Load() {
		t.Error("BodyLimitExceeded = true, want false")
	}
	if i.Hijacked.Load() {
		t.Error("Hijacked = true, want false")
	}
}

// T-CTX-02: the atomic fields are written from several goroutines while
// others read them, mirroring the real pipeline (Got1xxResponse runs on the
// transport's read goroutine, the body limiter on the body reader's). Must be
// clean under -race.
func TestReqctx_AtomicFieldsRace(t *testing.T) {
	const (
		writers = 16
		reads   = 500
	)

	info := &Info{
		RequestID:   "race-subject",
		ClientHost:  "app.local",
		ClientIP:    "198.51.100.9",
		ClientProto: "https",
		Start:       time.Now(),
	}
	ctx := With(context.Background(), info)

	var start sync.WaitGroup
	start.Add(1)
	var done sync.WaitGroup

	spawn := func(fn func(n int)) {
		done.Add(1)
		go func() {
			defer done.Done()
			start.Wait()
			for n := 1; n <= reads; n++ {
				fn(n)
			}
		}()
	}

	for w := 0; w < writers; w++ {
		w := w
		spawn(func(n int) { From(ctx).RoundTripStart.Store(int64(w*reads + n)) })
		spawn(func(n int) { From(ctx).FirstByte.Store(int64(w*reads + n)) })
		spawn(func(n int) { From(ctx).BodyLimitExceeded.Store(n%2 == 0) })
		spawn(func(n int) { From(ctx).Hijacked.Store(n%3 == 0) })
		spawn(func(int) { From(ctx).RoundTripStart.CompareAndSwap(0, 1) })
		spawn(func(n int) { From(ctx).FirstByte.Add(0); From(ctx).Hijacked.Swap(n%5 == 0) })
	}

	// Readers, including of the fields published before With.
	for r := 0; r < writers; r++ {
		spawn(func(int) {
			i := From(ctx)
			_ = i.RoundTripStart.Load()
			_ = i.FirstByte.Load()
			_ = i.BodyLimitExceeded.Load()
			_ = i.Hijacked.Load()
			if i.RequestID != "race-subject" || i.ClientProto != "https" {
				t.Errorf("immutable field changed under concurrency: %q/%q", i.RequestID, i.ClientProto)
			}
		})
	}

	// Concurrent readers of an absent Info must also be race-free: each gets
	// its own fallback.
	for r := 0; r < writers; r++ {
		spawn(func(n int) {
			i := From(context.Background())
			i.RoundTripStart.Store(int64(n))
			i.BodyLimitExceeded.Store(true)
			if got := i.RoundTripStart.Load(); got != int64(n) {
				t.Errorf("fallback Info is shared: RoundTripStart = %d, want %d", got, n)
			}
		})
	}

	start.Done()
	done.Wait()

	// Every writer stored a value in [1, writers*reads]; some write won.
	if got := info.RoundTripStart.Load(); got < 1 || got > int64(writers*reads) {
		t.Errorf("RoundTripStart = %d, want a value written by one of the writers", got)
	}
	if got := info.FirstByte.Load(); got < 1 || got > int64(writers*reads) {
		t.Errorf("FirstByte = %d, want a value written by one of the writers", got)
	}
}
