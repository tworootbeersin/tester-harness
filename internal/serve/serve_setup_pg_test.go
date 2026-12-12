package serve

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"tester-harness/internal/testkit/pgtest"
)

// TestSetupWiresHarness runs the full Setup composition root against a real
// Postgres with a minimal config (just the DSN). Setup has no error return after
// the DB connect, so this exercises the whole wiring path and asserts the Harness
// comes back fully assembled. Skips under -short.
func TestSetupWiresHarness(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("database:\n  dsn: \""+dsn+"\"\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	h, err := Setup(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if h.Close != nil {
		t.Cleanup(h.Close) // cancels background loops + closes the pool before the DB is dropped
	}

	if h.Server == nil {
		t.Error("Harness.Server is nil")
	}
	if h.Scheduler == nil {
		t.Error("Harness.Scheduler is nil")
	}
	if h.Metrics == nil || h.API == nil || h.Gateway == nil {
		t.Error("Harness HTTP handlers (Metrics/API/Gateway) should all be wired")
	}
	if h.Bus == nil {
		t.Error("Harness.Bus is nil")
	}
	if h.Close == nil {
		t.Error("Harness.Close is nil")
	}
	if h.RoleToolsFor == nil || h.RolePostureFor == nil {
		t.Error("Harness role resolvers (RoleToolsFor/RolePostureFor) should be set")
	}
}
