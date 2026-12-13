package agent

import (
	"context"
	"errors"
	"time"

	"github.com/lanrith/router-policy-agent/internal/policy"
)

// A small sampling/slew lag may shorten a lease, never extend it. Larger UTC
// discontinuities fail closed until UTC catches the monotonic lower bound.
const maximumClockLag = 250 * time.Millisecond

var errClockUnavailable = errors.New("agent: missing helper clock reading")

type clockReading struct {
	utc           time.Time
	authorization time.Time
	anchor        policy.AgeAnchor
}

// helperClock retains a process-local monotonic anchor independently of UTC
// directory/binding timestamps. The engine's transaction gate protects it.
// It is not persisted, reset by Start or supplied through reader IPC.
type helperClock struct {
	lastTick time.Time
	lower    time.Time
}

func (clock *helperClock) advance(utc, tick time.Time) (time.Time, error) {
	if clock == nil || tick.IsZero() {
		return time.Time{}, errors.New("agent: missing monotonic clock")
	}
	if utc.IsZero() {
		return time.Time{}, errClockUnavailable
	}
	utc = utc.Round(0).UTC()
	if clock.lastTick.IsZero() {
		clock.lastTick, clock.lower = tick, utc
		return utc, nil
	}
	elapsed := tick.Sub(clock.lastTick)
	if elapsed < 0 {
		return time.Time{}, errors.New("agent: monotonic clock regressed")
	}
	clock.lastTick = tick
	clock.lower = clock.lower.Add(elapsed)
	if utc.Before(clock.lower) {
		if clock.lower.Sub(utc) > maximumClockLag {
			return time.Time{}, errors.New("agent: utc clock lags elapsed authorization time")
		}
		return clock.lower, nil
	}
	clock.lower = utc
	return utc, nil
}

func (engine *Engine) now() (clockReading, error) {
	// Pin before the UTC callback: collecting the reading also consumes the
	// lifetime handed to the backend, even if that callback is slow.
	anchor := policy.CaptureAge()
	utc := engine.options.Clock().Round(0).UTC()
	// Sample after the trusted UTC callback: time spent collecting that reading
	// cannot be omitted from elapsed authorization age.
	authorization, err := engine.clock.advance(utc, time.Now())
	if err != nil {
		return clockReading{}, err
	}
	return clockReading{utc: utc, authorization: authorization, anchor: anchor}, nil
}

// The caller holds the startup gate with permissions sealed. Only an
// unavailable UTC sample can wait. A regressed clock still fails startup.
func (engine *Engine) startupClock(ctx context.Context) (clockReading, error) {
	for {
		if err := ctx.Err(); err != nil {
			return clockReading{}, err
		}
		now, err := engine.now()
		if engine.options.WaitingForClock == nil || !errors.Is(err, errClockUnavailable) {
			return now, err
		}
		if err := engine.options.WaitingForClock(ctx); err != nil {
			return clockReading{}, err
		}
		select {
		case <-ctx.Done():
			return clockReading{}, ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
