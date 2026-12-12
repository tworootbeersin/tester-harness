package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"tester-harness/internal/mcp"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerOpsecProfileTool exposes the harness's honest detectability self-profile.
func registerOpsecProfileTool(mcpServer *mcp.Server, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name:             "opsec_profile",
		ShortDescription: "What footprint this harness leaves during an engagement (detectability self-profile).",
		Description: "Return an honest OPSEC self-profile: the observable signals the harness and the tools it " +
			"runs emit during an authorized engagement, each with its source, the ATT&CK technique it maps to " +
			"(when applicable), how a defender detects it, and how easily it can be changed (fragility). Use it " +
			"to reason about detectability, to tell the operator what to expect, and to validate that a defensive " +
			"stack catches the harness during purple-team exercises. Pass `category` to filter " +
			"(process | network | web | timing | sandbox | note).",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"category": map[string]interface{}{
					"type":        "string",
					"description": "Optional filter: process | network | web | timing | sandbox | note.",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		cat := strings.TrimSpace(strings.ToLower(asString(args["category"])))
		var sigs []opsecprofile.Signal
		if cat != "" {
			sigs = opsecprofile.ByCategory(cat)
			if len(sigs) == 0 {
				return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: fmt.Sprintf(
					"No signals in category %q. Available: %s", cat, strings.Join(opsecprofile.Categories(), ", "))}}}, nil
			}
		} else {
			sigs = opsecprofile.All()
		}
		jsonBytes, _ := json.MarshalIndent(sigs, "", "  ")
		return &toolapi.ToolResult{
			Content: []toolapi.Content{{Type: "text", Text: renderPosture(ctx) + "\n" + renderOpsec(sigs) + "\n\n```json\n" + string(jsonBytes) + "\n```"}},
		}, nil
	})

	logger.Info("OPSEC profile tool registered successfully")
}

// renderPosture reports the active opsec posture and how it is selected, so the
// operator/brain can see which active controls (pacing + UA normalization) are
// in force right now.
func renderPosture(ctx context.Context) string {
	var b strings.Builder
	b.WriteString("Active opsec posture\n\n")
	if gp, ok := opsecprofile.ResolveGlobal(); ok {
		fmt.Fprintf(&b, "- Global HARNESS_OPSEC is set to %q (%s) — this supersedes any per-engagement/role posture.\n", gp.Name, gp.Label)
	} else {
		b.WriteString("- Global HARNESS_OPSEC is not set; each call uses the strictest of the client role's, the engagement's and the engagement role's posture, default off.\n")
		if p, src, ok := opsecprofile.EffectiveFromContext(ctx); ok {
			fmt.Fprintf(&b, "- This call's effective posture: %q (%s), from %s.\n", p.Name, p.Label, src)
		}
	}
	fmt.Fprintf(&b, "- Presets: %s.\n", strings.Join(opsecprofile.Postures(), ", "))
	b.WriteString("- Controls: pacing (governor) answers scan-rhythm; User-Agent normalization answers web-tool-user-agent.\n\n")
	return b.String()
}

func asString(v interface{}) string {
	s, _ := v.(string)
	return s
}

func renderOpsec(sigs []opsecprofile.Signal) string {
	var b strings.Builder
	b.WriteString("Harness OPSEC self-profile (what a defender can observe)\n\n")
	for _, s := range sigs {
		tech := ""
		if s.Technique != "" {
			tech = "  [" + s.Technique + "]"
		}
		fmt.Fprintf(&b, "- (%s) %s%s\n", s.Category, s.Signal, tech)
		fmt.Fprintf(&b, "    source:    %s\n", s.Source)
		fmt.Fprintf(&b, "    detect:    %s\n", s.Detection)
		fmt.Fprintf(&b, "    fragility: %s\n", s.Fragility)
	}
	return b.String()
}
