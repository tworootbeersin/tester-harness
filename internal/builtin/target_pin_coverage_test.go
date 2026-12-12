package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
)

// Every builtin argument that references an engagement or something it owns
// must be covered by the session target pin, or a pinned session could reach
// another target. serve runs the same check at startup.
func TestTargetPinCoversEveryEngagementReference(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	RegisterAll(RegisterDeps{Server: srv, Logger: zap.NewNop()})

	// Guard against a vacuous pass: the builtins must actually be registered.
	for _, name := range []string{mcp.ToolGetEngagement, mcp.ToolScheduleCreate, toolRunExploit} {
		if _, _, err := srv.CallTool(context.Background(), name, map[string]interface{}{}); err != nil && strings.Contains(err.Error(), "not found") {
			t.Fatalf("builtin %s did not register with nil deps: %v", name, err)
		}
	}
	if gaps := srv.UncoveredEngagementRefs(); len(gaps) > 0 {
		t.Errorf("engagement references not covered by the session target pin (internal/mcp/target_pin.go): %v", gaps)
	}
}
