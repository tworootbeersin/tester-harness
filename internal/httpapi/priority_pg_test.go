package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

func TestVulnerabilityPriorityRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	d := f.deps
	h := New(d).Handler()

	fid, _, err := d.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: f.eng.ID, TargetID: f.eng.TargetID, Title: "RCE", Severity: "HIGH",
		Fingerprint: "fp-prio-route", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	path := "/api/vulnerabilities/" + strconv.FormatInt(fid, 10) + "/priority"

	// Before a decision exists, the route is a 404.
	if rec := get(h, path); rec.Code != http.StatusNotFound {
		t.Fatalf("priority before compute = %d: %s", rec.Code, rec.Body.String())
	}

	if _, err := d.Priority.Recompute(ctx, fid); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	got := mustOK[map[string]any](t, h, path)
	latest, _ := got["latest"].(map[string]any)
	if latest == nil {
		t.Fatalf("no latest decision: %v", got)
	}
	if latest["policy_version"] != "default@2" {
		t.Errorf("policy_version = %v, want default@2", latest["policy_version"])
	}
	if r, _ := latest["rationale"].(string); !strings.Contains(r, "policy default@2") {
		t.Errorf("rationale = %q, want it to name the policy", r)
	}
	if hist, _ := got["history"].([]any); len(hist) != 1 {
		t.Errorf("history = %v, want 1 entry", got["history"])
	}

	// A finding with no decision, and an unknown id, are both 404s.
	if rec := get(h, "/api/vulnerabilities/999999/priority"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown finding priority = %d, want 404", rec.Code)
	}
}
