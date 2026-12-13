package agent

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestStartupWaitsSealedForSynchronizedTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, options := newOwnershipFixture(t)
		start := time.Now()
		const outage = 215 * time.Second
		options.Clock = func() time.Time {
			if time.Since(start) < outage {
				return time.Time{}
			}
			return f.utc()
		}
		notifications := 0
		options.WaitingForClock = func(ctx context.Context) error {
			notifications++
			if !slices.Equal(f.events, []string{"seal", "load", "seal"}) || f.epoch != 0 || f.refreshes != 0 || len(f.firewall.active) != 0 {
				t.Fatal("helper did not remain sealed while waiting", f.events)
			}
			return ctx.Err()
		}
		engine, err := New(f.baseline, options)
		if err != nil {
			t.Fatal(err)
		}

		if err := engine.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		if notifications != 43 || time.Since(start) != outage || !engine.startupTime.Equal(f.utc()) || f.epoch != 1 {
			t.Fatal("startup did not use the first synchronized sample", notifications, engine.startupTime)
		}
		f.bindings.ObservedAt = f.utc().Add(-time.Second)
		if err := engine.checkStartupBindings(t.Context(), f.bindings); !errors.Is(err, errPreStartupBindings) {
			t.Fatal("bindings from the wait were accepted", err)
		}
		f.directory.ObservedAt = f.bindings.ObservedAt
		if _, err := engine.Process(t.Context(), f.directory); err == nil || f.store.saves != 0 || len(f.firewall.active) != 0 {
			t.Fatal("directory evidence from the wait was admitted", err)
		}
	})
}

func TestStartupClockWaitCanBeInterrupted(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f, options := newOwnershipFixture(t)
		options.Clock = func() time.Time { return time.Time{} }
		options.WaitingForClock = func(ctx context.Context) error { return ctx.Err() }
		engine, err := New(f.baseline, options)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()

		err = engine.Start(ctx)
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second || engine.started || f.epoch != 0 {
			t.Fatal("clock wait ignored cancellation or started enforcement", err)
		}
	})
}

func TestStartupClockWaitPreservesFailureChecks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		first := f.engine(t, f.options(Enforce))
		if _, err := first.Process(t.Context(), f.directory); err != nil {
			t.Fatal(err)
		}
		options := f.options(Enforce)
		failNotify := true
		options.Clock = func() time.Time { return time.Time{} }
		options.WaitingForClock = func(context.Context) error {
			if len(f.firewall.active) != 0 || len(f.firewall.cohort) != 1 {
				t.Fatal("startup did not withdraw grants and restore deny history before waiting")
			}
			if failNotify {
				return errFixture
			}
			return nil
		}
		engine, err := New(f.baseline, options)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Start(t.Context()); !errors.Is(err, errFixture) || engine.started {
			t.Fatal("failed supervisor notification was ignored", err)
		}

		failNotify = false
		options.Clock = func() time.Time { return f.store.document.Ledger.LastValidated.Add(-time.Second) }
		engine, err = New(f.baseline, options)
		if err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		if err := engine.Start(t.Context()); err == nil || engine.started || !time.Now().Equal(before) {
			t.Fatal("clock earlier than durable state was accepted or retried", err)
		}
	})
}
