package preflight

import "testing"

func TestCheckEngagementRequirement(t *testing.T) {
	for raw, want := range map[string]Status{"": StatusOK, "true": StatusOK, "1": StatusOK, "false": StatusWarn, "0": StatusWarn, "bogus": StatusOK} {
		if got := checkEngagementRequirement(raw).Status; got != want {
			t.Errorf("REQUIRE_ENGAGEMENT=%q: status %s, want %s", raw, got, want)
		}
	}
}
