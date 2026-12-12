package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

type roeClassPolicyFunc func(engagementID, roeID int64, class string) (bool, error)

func (f roeClassPolicyFunc) PermitsDangerousClass(_ context.Context, engagementID, roeID int64, class string) (bool, error) {
	return f(engagementID, roeID, class)
}

func TestRequiredRoEClassOnBothEntryPoints(t *testing.T) {
	t.Parallel()
	tool := loadH2Tool(t, "h2-resilience")
	e, _ := newRejectExecutor(t, []config.ToolConfig{*tool, pingerTool(true)})
	args := map[string]any{"target": "192.0.2.1:443", "class": "rapid-reset"}
	scope := sandbox.Scope{CIDRs: []string{"192.0.2.0/24"}, DryRun: true}
	binder := sandbox.NewBinding()
	sandbox.BindTo(binder, 7, "", "", sandbox.EngagementState{Scope: scope, RoE: sandbox.RoERef{RoEID: 9, SignoffID: 2}})
	signed := sandbox.WithBinder(context.Background(), binder)
	var rule string
	e.SetRejectionObserver(func(_ context.Context, _, r string, argv []string, _ string) {
		rule = r
		if len(argv) != 0 {
			t.Errorf("refusal had built argv: %v", argv)
		}
	})

	for _, tc := range []struct {
		name        string
		ctx         context.Context
		hasReader   bool
		permitted   bool
		readErr     error
		wantRead    bool
		wantAllowed bool
	}{
		{name: "unbound", ctx: context.Background(), hasReader: true},
		{name: "no signed version", ctx: boundCtx(7, scope), hasReader: true},
		{name: "no reader", ctx: signed},
		{name: "class omitted", ctx: signed, hasReader: true, wantRead: true},
		{name: "read failed", ctx: signed, hasReader: true, permitted: true, readErr: errors.New("read failed"), wantRead: true},
		{name: "opted in", ctx: signed, hasReader: true, permitted: true, wantRead: true, wantAllowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads int
			e.SetRoEClassPolicy(nil)
			if tc.hasReader {
				e.SetRoEClassPolicy(roeClassPolicyFunc(func(engID, roeID int64, class string) (bool, error) {
					reads++
					if engID != 7 || roeID != 9 || class != roe.ClassResourceExhaustion {
						t.Errorf("lookup = %d, %d, %q", engID, roeID, class)
					}
					return tc.permitted, tc.readErr
				}))
			}
			check := func(entry string, r *toolapi.ToolResult) {
				t.Helper()
				if tc.wantAllowed {
					if r == nil || r.IsError || !strings.Contains(r.Content[0].Text, "PLANNED, NOT EXECUTED") {
						t.Errorf("%s = %+v, want a plan", entry, r)
					}
				} else if r == nil || !r.IsError || rule != RuleRoEClassRequired || !strings.Contains(r.Content[0].Text, tool.RequiresRoEClass) {
					t.Errorf("%s = %+v (rule %q), want RoE class refusal", entry, r, rule)
				}
			}
			rule = ""
			res, err := e.ExecuteTool(tc.ctx, tool.Name, args)
			if err != nil {
				t.Fatal(err)
			}
			check("ExecuteTool", res)
			rule = ""
			check("GateShellCommand", e.GateShellCommand(tc.ctx, tool.Name, "echo checked"))
			wantReads := 0
			if tc.wantRead {
				wantReads = 2
			}
			if reads != wantReads {
				t.Errorf("lookup count = %d, want %d", reads, wantReads)
			}
		})
	}

	e.SetRoEClassPolicy(roeClassPolicyFunc(func(int64, int64, string) (bool, error) {
		t.Fatal("tool without a required class read the RoE")
		return false, nil
	}))
	res, err := e.ExecuteTool(signed, "pinger", map[string]any{"target": "192.0.2.1"})
	if err != nil || res == nil || res.IsError || !strings.Contains(res.Content[0].Text, "PLANNED, NOT EXECUTED") {
		t.Errorf("tool without an RoE class = %+v, %v; want a plan", res, err)
	}
}

func TestRoEClassOptInStillRequiresApproval(t *testing.T) {
	t.Parallel()
	tool := loadH2Tool(t, "h2-resilience")
	e, _ := newRejectExecutor(t, []config.ToolConfig{*tool})
	e.SetRoEClassPolicy(roeClassPolicyFunc(func(int64, int64, string) (bool, error) { return true, nil }))
	approval := newFakeGate()
	approval.decide = func(int64) (bool, string) { return false, "approval test" }
	e.SetApprovals(OperatorApproval{Gate: approval})
	scope := sandbox.Scope{CIDRs: []string{"192.0.2.0/24"}, RequireApproval: &sandbox.ApprovalRules{HighRisk: true}}
	binder := sandbox.NewBinding()
	sandbox.BindTo(binder, 7, "", "", sandbox.EngagementState{Scope: scope, RoE: sandbox.RoERef{RoEID: 9, SignoffID: 2}})
	ctx := sandbox.WithBinder(context.Background(), binder)
	res, err := e.ExecuteTool(ctx, tool.Name, map[string]any{"target": "192.0.2.1:443", "class": "rapid-reset"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "DENIED") {
		t.Fatalf("opted-in tool with denied approval = %+v, %v", res, err)
	}
	if reqs := approval.requests(); len(reqs) != 1 || reqs[0].ToolName != tool.Name {
		t.Fatalf("approvals requested = %+v, want one for %s", reqs, tool.Name)
	}
}
