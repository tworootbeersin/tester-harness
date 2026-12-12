package builtin

import (
	"context"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type detectionDeps struct {
	server   *mcp.Server
	attempts *pgdb.ExploitAttempts
	results  *pgdb.DetectionResults
	// siem is the configured SIEM source; nil when none is configured.
	siem   detection.Source
	logger *zap.Logger
}

const adjudicateTimeout = 60 * time.Second

func registerDetectionTools(d detectionDeps) {
	if d.server == nil {
		return
	}
	if d.logger == nil {
		d.logger = zap.NewNop()
	}

	tool := toolapi.Tool{
		Name:             mcp.ToolAdjudicateAttempt,
		ShortDescription: "Record whether the defender detected an exploit attempt.",
		Description: "Adjudicate one exploit attempt: did the defensive stack detect it? " +
			"With source=wazuh the configured SIEM is queried for alerts on the attempt's asset and " +
			"ATT&CK technique around the time it ran; if the SIEM can't be reached the verdict is " +
			"'unknown', never 'missed'. With source=manual the operator states the outcome: " +
			"detected=true must cite the alert (alert_ref). The verdict is stored per attempt and " +
			"source, feeds the engagement's coverage grid, and is returned.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"attempt_id": map[string]interface{}{"type": "integer", "description": "Exploit attempt to adjudicate (required)."},
				"source": map[string]interface{}{"type": "string", "enum": []string{detection.SourceWazuh, detection.SourceManual},
					"description": "Where the verdict comes from. Defaults to wazuh when a SIEM is configured, otherwise manual."},
				"detected":  map[string]interface{}{"type": "boolean", "description": "Manual only: whether the attempt was detected (required for manual)."},
				"alert_ref": map[string]interface{}{"type": "string", "description": "Manual only: the alert that detected it (required when detected=true)."},
				"severity":  map[string]interface{}{"type": "string", "description": "Manual only: alert severity, if known."},
				"ambiguous": map[string]interface{}{"type": "boolean", "description": "Manual only: the alert only loosely matches the attempt (scored as partial)."},
			},
			"required": []string{"attempt_id"},
		},
	}

	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		if d.attempts == nil || d.results == nil {
			return errResult("Adjudication requires Postgres."), nil
		}
		id, ok := toInt64(args["attempt_id"])
		if !ok || id <= 0 {
			return errResult("Missing or invalid `attempt_id`."), nil
		}

		src, by, msg := d.sourceFor(args)
		if msg != "" {
			return errResult(msg), nil
		}

		ctx, cancel := context.WithTimeout(ctx, adjudicateTimeout)
		defer cancel()
		att, err := d.attempts.Get(ctx, id)
		if err != nil {
			return errResult(err.Error()), nil
		}
		res, err := adjudicateAttempt(ctx, d.results, src, att, by)
		if err != nil {
			return errResult(err.Error()), nil
		}
		d.logger.Info("exploit attempt adjudicated",
			zap.Int64("attempt_id", att.ID), zap.Int64("engagement_id", att.EngagementID),
			zap.String("source", res.Source), zap.String("verdict", res.Verdict))
		return jsonResult(res), nil
	})
}

// sourceFor picks the detection source for one call. It returns the source,
// who adjudicated, or a user-facing error message.
func (d detectionDeps) sourceFor(args map[string]interface{}) (detection.Source, string, string) {
	name := stringArg(args["source"])
	if name == "" {
		name = detection.SourceManual
		if d.siem != nil {
			name = d.siem.Name()
		}
	}
	switch name {
	case detection.SourceManual:
		detected, ok := args["detected"].(bool)
		if !ok {
			return nil, "", "Manual adjudication requires `detected` (true or false)."
		}
		alertRef := stringArg(args["alert_ref"])
		if detected && alertRef == "" {
			return nil, "", "A manual 'detected' verdict must cite the alert: pass `alert_ref`."
		}
		return detection.Manual{Adjudication: detection.ManualAdjudication{
			Detected:  detected,
			AlertRef:  alertRef,
			Severity:  stringArg(args["severity"]),
			Ambiguous: boolArg(args["ambiguous"]),
			By:        "operator",
		}}, "operator", ""
	case detection.SourceWazuh:
		if d.siem == nil || d.siem.Name() != detection.SourceWazuh {
			return nil, "", "No Wazuh source is configured (detection.wazuh.enabled)."
		}
		return d.siem, "wazuh", ""
	default:
		return nil, "", "Unknown `source`; use wazuh or manual."
	}
}
