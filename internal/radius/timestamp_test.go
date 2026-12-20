package radius

import (
	"strconv"
	"testing"
	"time"
)

func TestAccountingTimestampResolution(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		offset  int64
		delay   string
		wantAge time.Duration
		reject  bool
	}{
		{name: "same second", delay: "0"},
		{name: "next second", offset: 1, delay: "0"},
		{name: "previous second", offset: -1, delay: "0", wantAge: time.Second},
		{name: "delay retained", offset: 1, delay: "2", wantAge: 2 * time.Second},
		{name: "excess delay discrepancy", offset: 1, delay: "5", reject: true},
		{name: "future beyond rounding", offset: 2, delay: "0", reject: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := fixtureEvent("Start", 0)
			raw.EventTime = strconv.FormatInt(raw.ReceivedAt+tc.offset, 10)
			raw.DelaySeconds = tc.delay

			result, err := Replay(fixtureHistory(t, raw), fixtureScope(), fixtureTime().Add(time.Millisecond))

			if tc.reject {
				if err == nil || len(result.Sessions) != 0 {
					t.Fatalf("accepted invalid timestamp: %+v", result)
				}
				return
			}
			if err != nil || len(result.Sessions) != 1 {
				t.Fatalf("replay: %+v, %v", result, err)
			}
			got := result.Sessions[0]
			want := fixtureTime().Add(-tc.wantAge)
			if !got.ObservedAt.Equal(want) || !got.StartedAt.Equal(want) || !got.ValidUntil.Equal(want.Add(Freshness)) {
				t.Fatalf("unexpected evidence lifetime: %+v", got)
			}
		})
	}
}
