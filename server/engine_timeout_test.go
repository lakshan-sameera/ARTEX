package server

import "testing"

func TestAdaptiveTimeoutHardSeconds(t *testing.T) {
	t.Setenv("ARTEX_TASK_TIMEOUT_MAX_SECONDS", "")
	if got := adaptiveTimeoutHardSeconds(100); got != 400 {
		t.Errorf("default = %d, want 400 (4x)", got)
	}
	t.Setenv("ARTEX_TASK_TIMEOUT_MAX_SECONDS", "1000")
	if got := adaptiveTimeoutHardSeconds(100); got != 1000 {
		t.Errorf("override = %d, want 1000", got)
	}
	t.Setenv("ARTEX_TASK_TIMEOUT_MAX_SECONDS", "50")
	if got := adaptiveTimeoutHardSeconds(100); got != 400 {
		t.Errorf("too-small override = %d, want 400 (ignored)", got)
	}
	if got := adaptiveTimeoutHardSeconds(0); got != 0 {
		t.Errorf("zero soft = %d, want 0", got)
	}
}

func TestAdaptiveTimeoutEnabled(t *testing.T) {
	t.Setenv("ARTEX_ADAPTIVE_TIMEOUT", "")
	if adaptiveTimeoutEnabled() {
		t.Error("default should be OFF")
	}
	for _, v := range []string{"1", "true", "on", "YES"} {
		t.Setenv("ARTEX_ADAPTIVE_TIMEOUT", v)
		if !adaptiveTimeoutEnabled() {
			t.Errorf("%q should enable", v)
		}
	}
	t.Setenv("ARTEX_ADAPTIVE_TIMEOUT", "0")
	if adaptiveTimeoutEnabled() {
		t.Error("0 should be OFF")
	}
}
