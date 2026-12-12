package preflight

// checkClientKey reports whether every agent action is attributable to a
// client key: with REQUIRE_CLIENT_KEY the shared admin token cannot act as an
// agent, so each agent holds its own key.
func checkClientKey(requireRoE, requireClientKey bool) Check {
	const name = "client-key"
	switch {
	case requireClientKey:
		return Check{Name: name, Status: StatusOK, Detail: "REQUIRE_CLIENT_KEY is set: every agent acts under its own client key"}
	case requireRoE:
		return Check{
			Name:   name,
			Status: StatusWarn,
			Detail: "REQUIRE_ROE is set without REQUIRE_CLIENT_KEY: an agent using the shared admin token acts unattributed to any client key",
			Remedy: "issue each agent its own key (POST /api/api-keys), then set REQUIRE_CLIENT_KEY=true",
		}
	default:
		return Check{Name: name, Status: StatusOK, Detail: "REQUIRE_CLIENT_KEY is off: agents may use the shared admin token, labelled as such"}
	}
}
