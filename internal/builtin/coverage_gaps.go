package builtin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"tester-harness/internal/attck"
	"tester-harness/internal/attck/detgaps"
	"tester-harness/internal/attck/toolmap"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// registerCoverageGapsTool exposes a purple-team ATT&CK gap report: for the
// techniques the offensive toolset exercises, which have a detection available
// in the agentic-attack-detections pack and which are blind spots worth
// exercising to find holes in a defensive stack. It is a static catalogue
// comparison and needs no database or live SIEM.
func registerCoverageGapsTool(mcpServer *mcp.Server, logger *zap.Logger) {
	tool := toolapi.Tool{
		Name:             "coverage_gaps",
		ShortDescription: "Purple-team ATT&CK gap report: offensive techniques vs. available detections.",
		Description: "Report, for the ATT&CK techniques the harness's offensive tools exercise, which have a " +
			"detection available in the ThreatDefence/agentic-attack-detections pack and which are blind " +
			"spots. Blind spots are the techniques most worth exercising to find holes in a defensive stack. " +
			"By default it covers every tool with an ATT&CK mapping; pass `tools` to scope it to a specific " +
			"toolset (e.g. an engagement role's tools), or `techniques` to check specific ATT&CK IDs directly. " +
			"This is a static comparison of the tool→technique map against the pack's technique coverage; it " +
			"does not query a live SIEM. The offensive map uses ATT&CK v" + attck.DatasetVersion +
			"; the detection pack uses " + detgaps.DatasetVersion() + ".",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"tools": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Optional: restrict to these tool names. Default: all tools with an ATT&CK mapping.",
				},
				"techniques": map[string]interface{}{
					"type":        "array",
					"items":       map[string]interface{}{"type": "string"},
					"description": "Optional: check these ATT&CK technique IDs directly instead of deriving from tools.",
				},
			},
		},
	}

	mcpServer.RegisterTool(tool, func(_ context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		toolTechniques := gapInputs(args)
		rep := detgaps.BuildGapReport(toolTechniques, attck.DatasetVersion)
		jsonBytes, _ := json.MarshalIndent(rep, "", "  ")
		return &toolapi.ToolResult{
			Content: []toolapi.Content{
				{Type: "text", Text: renderGapReport(rep) + "\n\n```json\n" + string(jsonBytes) + "\n```"},
			},
		}, nil
	})

	logger.Info("Coverage gaps tool registered successfully")
}

// gapInputs resolves the tool→techniques map a gap report is built from: an
// explicit technique list wins, else an explicit tool list, else every mapped tool.
func gapInputs(args map[string]interface{}) map[string][]string {
	if ids := coverageStrings(args["techniques"]); len(ids) > 0 {
		m := map[string][]string{}
		for _, id := range ids {
			m["(requested)"] = append(m["(requested)"], attck.Normalize(id))
		}
		return m
	}
	if names := coverageStrings(args["tools"]); len(names) > 0 {
		m := map[string][]string{}
		for _, name := range names {
			if techs := toolmap.Techniques(name); len(techs) > 0 {
				m[name] = techs
			}
		}
		return m
	}
	return toolmap.All()
}

func coverageStrings(v interface{}) []string {
	raw, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func renderGapReport(rep detgaps.GapReport) string {
	var b strings.Builder
	b.WriteString("Purple-team ATT&CK coverage gap report\n")
	fmt.Fprintf(&b, "Offensive map: ATT&CK v%s (harness tool->technique)\n", rep.OffensiveATTCKVersion)
	fmt.Fprintf(&b, "Detections:    %s (%s)\n\n", rep.DetectionATTCKVersion, rep.DetectionSource)
	fmt.Fprintf(&b, "%d techniques exercised · %d with a detection available · %d blind spots\n",
		rep.TechniquesExercised, rep.WithDetection, rep.BlindSpots)

	var blind, covered []detgaps.TechniqueGap
	for _, row := range rep.Techniques {
		if row.DetectionAvailable {
			covered = append(covered, row)
		} else {
			blind = append(blind, row)
		}
	}

	if len(blind) > 0 {
		b.WriteString("\nBLIND SPOTS (exercised by your tools, no detection in the pack):\n")
		for _, r := range blind {
			fmt.Fprintf(&b, "  %-10s %-34s %s\n", r.Technique, truncate(r.Name, 34), strings.Join(r.Tools, ", "))
		}
	}
	if len(covered) > 0 {
		b.WriteString("\nCOVERED (detection available; score = pack signal strength):\n")
		for _, r := range covered {
			fmt.Fprintf(&b, "  %-10s %-34s score %-5d [%s] %s\n",
				r.Technique, truncate(r.Name, 34), r.DetectionScore,
				strings.Join(r.RuleTypes, " "), strings.Join(r.Tools, ", "))
		}
	}
	return b.String()
}
