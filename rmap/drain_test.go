package main

import (
	"os"
	"sync"
	"testing"
	"time"
)

// TestDrainReadyFrags_ReleasesOnlyExpired is the memory guard.
//
// Before the inline drain, every pendingFrag went to a GLOBAL collector and was
// freed only after the entire run: 10k targets x 43 fragment probes x ~12 KB =
// 5.2 GB held for 8 hours (200k targets = 103 GB, an OOM). Draining inside the
// probe loop bounds it by the fragment RATE instead of the run TOTAL.
//
// The drain must be exact in both directions: releasing a fragment before its
// read deadline loses a late reply that has not landed yet, and keeping one past
// its deadline is the leak we are fixing.
func TestDrainReadyFrags_ReleasesOnlyExpired(t *testing.T) {
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("no %s: %v", os.DevNull, err)
	}
	defer devnull.Close()

	r := newDrainTestRunner(time.Minute)
	now := time.Now()
	pending := []*pendingFrag{
		{probeID: "expired-long", firedAt: now.Add(-10 * time.Minute)},
		{probeID: "expired-just", firedAt: now.Add(-61 * time.Second)},
		{probeID: "still-waiting", firedAt: now.Add(-1 * time.Second)},
		{probeID: "just-fired", firedAt: now},
	}

	keep := r.drainReadyFrags(devnull, pending, map[string]int{}, false)
	if len(keep) != 2 {
		t.Fatalf("expected the 2 un-expired fragments to be kept, got %d", len(keep))
	}
	for _, pf := range keep {
		if pf.probeID != "still-waiting" && pf.probeID != "just-fired" {
			t.Errorf("released %q before its read deadline — its late reply may not have landed yet", pf.probeID)
		}
	}
}

// TestDrainReadyFrags_ForceReleasesAll: the end-of-run grace has already slept
// fragWait, so force must release everything — anything left behind would never
// be written to the CSV at all.
func TestDrainReadyFrags_ForceReleasesAll(t *testing.T) {
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("no %s: %v", os.DevNull, err)
	}
	defer devnull.Close()

	r := newDrainTestRunner(time.Hour) // deadline far in the future
	now := time.Now()
	pending := []*pendingFrag{
		{probeID: "a", firedAt: now},
		{probeID: "b", firedAt: now},
	}
	if keep := r.drainReadyFrags(devnull, pending, nil, true); len(keep) != 0 {
		t.Errorf("force must release every fragment, %d left unresolved (their rows would be lost)", len(keep))
	}
}

// TestDrainReadyFrags_Empty: called once per probe iteration, so the empty case
// is the hot path.
func TestDrainReadyFrags_Empty(t *testing.T) {
	r := newDrainTestRunner(time.Minute)
	if got := r.drainReadyFrags(nil, nil, nil, false); len(got) != 0 {
		t.Errorf("empty input must stay empty, got %d", len(got))
	}
}

func newDrainTestRunner(wait time.Duration) *ttlRunner {
	return &ttlRunner{
		cfg:          &EngineConfig{},
		fragWait:     wait,
		outMu:        &sync.Mutex{},
		perIPStarted: map[string]bool{},
	}
}
