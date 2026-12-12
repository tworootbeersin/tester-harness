package preflight

import "testing"

func TestCheckClientKey(t *testing.T) {
	for _, tc := range []struct {
		roe, key bool
		want     Status
	}{{false, false, StatusOK}, {true, false, StatusWarn}, {true, true, StatusOK}, {false, true, StatusOK}} {
		if got := checkClientKey(tc.roe, tc.key); got.Status != tc.want || got.Name != "client-key" {
			t.Errorf("REQUIRE_ROE=%v REQUIRE_CLIENT_KEY=%v: %+v, want %s", tc.roe, tc.key, got, tc.want)
		}
	}
}
