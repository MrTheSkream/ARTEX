package server

import (
	"context"
	"strings"
	"testing"
)

// A pending planner steer must interrupt the next ACTIONABLE tool, never a
// write-back/bookkeeping call: blocking the latter loses recorded recon for no
// safety gain (task 27 #975 lost an insert_assets to a steer and had to retry).
func TestSteerHooksExemptsWriteBackTools(t *testing.T) {
	pending := true
	h := steerHooks{drain: func() (string, bool) {
		if pending {
			pending = false
			return "stay strictly on target, TCP-only", true
		}
		return "", false
	}}

	// Write-back tools pass through and do NOT consume the pending steer.
	for _, tool := range []string{"insert_assets", "record_fact", "report_finding", "record_coverage"} {
		if block, _, _ := h.PreToolUse(context.Background(), tool, nil); block {
			t.Fatalf("%s was blocked by a pending steer; write-back tools must pass through", tool)
		}
	}

	// The next actionable tool receives (and consumes) the steer.
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !block || !strings.Contains(msg, "real-time steering") {
		t.Fatalf("actionable tool did not receive the steer: block=%v msg=%q", block, msg)
	}

	// The steer is one-shot: a following actionable tool is not blocked.
	if block, _, _ := h.PreToolUse(context.Background(), "Bash", nil); block {
		t.Fatal("steer should be one-shot; the second actionable call must not be blocked")
	}
}
