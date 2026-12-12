package preflight

import (
	"strconv"
	"strings"
)

// checkEngagementRequirement reports whether target-touching tools need a bound
// engagement (REQUIRE_ENGAGEMENT, default on). Off is a warning: with no
// engagement the scope is empty and the gate allows any target.
func checkEngagementRequirement(raw string) Check {
	required := true
	if v := strings.TrimSpace(raw); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			required = b
		}
	}
	if required {
		return Check{Name: "engagement", Status: StatusOK, Detail: "target-touching tools require a bound engagement"}
	}
	return Check{
		Name:   "engagement",
		Status: StatusWarn,
		Detail: "REQUIRE_ENGAGEMENT=false: target-touching tools run with no engagement, so no scope applies",
		Remedy: "leave REQUIRE_ENGAGEMENT unset (on) outside an isolated lab",
	}
}

func envTrue(raw string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && b
}
