package serve

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/opsecprofile"
)

type fakeOpsec struct {
	opsec, role string
	err         error
}

func (f fakeOpsec) OpsecFor(context.Context, int64) (string, string, error) {
	return f.opsec, f.role, f.err
}

func TestPostureContextPicksStrictestSource(t *testing.T) {
	roles := func(role string) string {
		return map[string]string{"Recon": "stealth", "Loud": "off"}[role]
	}
	cases := []struct {
		name       string
		store      opsecLookup
		rolePost   string
		engagement int64
		wantName   string
		wantSrc    string
	}{
		{"nothing set", fakeOpsec{}, "", 1, opsecprofile.PostureOff, opsecprofile.SourceDefault},
		{"client role only, unbound call", fakeOpsec{opsec: "paranoid"}, "normal", 0, opsecprofile.PostureNormal, opsecprofile.SourceRole},
		{"engagement stricter than client role", fakeOpsec{opsec: "paranoid"}, "normal", 1, opsecprofile.PostureParanoid, opsecprofile.SourceEngagement},
		{"client role stricter than engagement", fakeOpsec{opsec: "off"}, "stealth", 1, opsecprofile.PostureStealth, opsecprofile.SourceRole},
		{"engagement role stricter", fakeOpsec{opsec: "normal", role: "Recon"}, "", 1, opsecprofile.PostureStealth, opsecprofile.SourceEngagementRole},
		{"loose engagement role ignored", fakeOpsec{opsec: "normal", role: "Loud"}, "", 1, opsecprofile.PostureNormal, opsecprofile.SourceEngagement},
		{"lookup error keeps client role", fakeOpsec{err: errors.New("db down")}, "stealth", 1, opsecprofile.PostureStealth, opsecprofile.SourceRole},
		{"no store keeps client role", nil, "normal", 1, opsecprofile.PostureNormal, opsecprofile.SourceRole},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.rolePost != "" {
				ctx = opsecprofile.WithRolePosture(ctx, tc.rolePost)
			}
			out := postureContext(tc.store, roles, zap.NewNop())(ctx, tc.engagement)
			p, src, ok := opsecprofile.EffectiveFromContext(out)
			if !ok || p.Name != tc.wantName || src != tc.wantSrc {
				t.Errorf("effective = %s from %q (ok=%v), want %s from %q", p.Name, src, ok, tc.wantName, tc.wantSrc)
			}
		})
	}
}
