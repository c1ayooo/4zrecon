package ghintel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadStateMissingIsEmpty(t *testing.T) {
	state, err := LoadState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != StateVersion || state.Queries == nil || len(state.Queries) != 0 {
		t.Fatalf("state = %+v", state)
	}
}

func TestStateRoundTripIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	state := &State{Version: StateVersion, Queries: map[string]QueryState{
		"q1": {Baseline: true, LastRun: now, Seen: map[string]time.Time{"k": now}},
	}}
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	qs := loaded.Queries["q1"]
	if !qs.Baseline || !qs.LastRun.Equal(now) || !qs.Seen["k"].Equal(now) {
		t.Fatalf("loaded = %+v", qs)
	}
}

func TestLoadStateCorruptionIsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(path); err == nil || !strings.Contains(err.Error(), "损坏") {
		t.Fatalf("error = %v", err)
	}
	// The broken file is reported, not cleared.
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{not json" {
		t.Fatalf("file was changed: %q / %v", data, err)
	}
}
