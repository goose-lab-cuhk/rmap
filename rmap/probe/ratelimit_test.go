package probe

import (
	"testing"
	"time"
)

// drainTokens consumes tokens at the producer's pace for window d and
// returns how many were released. Blocks on each token, so the count is
// the limiter's actual delivery rate over the window.
func drainTokens(d time.Duration) int {
	deadline := time.After(d)
	n := 0
	for {
		select {
		case <-ppsTokens:
			n++
		case <-deadline:
			return n
		}
	}
}

// TestConfigurePPS_Disabled verifies pps<=0 leaves the limiter off so
// awaitSendToken is a no-op (unlimited sending).
func TestConfigurePPS_Disabled(t *testing.T) {
	ConfigurePPS(0)
	if ppsTokens != nil {
		t.Fatalf("ConfigurePPS(0) should disable limiting, got non-nil channel")
	}
	awaitSendToken() // must not block / panic
}

// TestConfigurePPS_RoundRate checks a round rate delivers roughly the
// configured packets/sec (catches gross errors like a 10x miscalc).
func TestConfigurePPS_RoundRate(t *testing.T) {
	const pps = 4000
	ConfigurePPS(pps)
	const window = 300 * time.Millisecond
	got := drainTokens(window)
	want := float64(pps) * window.Seconds() // 1200
	if float64(got) < want*0.6 || float64(got) > want*1.4 {
		t.Fatalf("pps=%d over %v: got %d tokens, want ~%.0f (±40%%)", pps, window, got, want)
	}
}

// TestConfigurePPS_FractionalRate guards the carried-remainder logic: a
// rate that is NOT a multiple of the 200 Hz tick (150 pps) must still
// average to 150/s, not collapse to a tick-truncated 100/s.
func TestConfigurePPS_FractionalRate(t *testing.T) {
	const pps = 150
	ConfigurePPS(pps)
	const window = time.Second
	got := drainTokens(window)
	// Truncation-to-tick would yield ~100; require well above that.
	if got < 120 || got > 190 {
		t.Fatalf("pps=%d over %v: got %d tokens, want ~150 (truncation bug yields ~100)", pps, window, got)
	}
}
