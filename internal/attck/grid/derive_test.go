package grid

import (
	"encoding/json"
	"testing"
	"time"

	"tester-harness/internal/attck"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
)

func executed(id int64, technique string) pgdb.ExploitAttempt {
	return pgdb.ExploitAttempt{
		ID: id, EngagementID: 1, ATTCKTechniqueID: technique,
		Mode: pgdb.AttemptModeExecuted, Outcome: pgdb.OutcomeInconclusive,
		TargetAsset: "10.0.0.5", CreatedAt: time.Unix(1_700_000_000, 0).UTC(),
	}
}

func verdict(attemptID int64, v string) pgdb.DetectionResult {
	return pgdb.DetectionResult{
		ExploitAttemptID: attemptID, EngagementID: 1, Verdict: v,
		Source: detection.SourceManual, QueryStatus: detection.QueryAnswered,
	}
}

func cellFor(t *testing.T, g Grid, tactic, technique string) Cell {
	t.Helper()
	for _, c := range g.Cells {
		if c.Tactic == tactic && c.ATTCKTechniqueID == technique {
			return c
		}
	}
	t.Fatalf("no cell for %s/%s", tactic, technique)
	return Cell{}
}

// TestUnknownIsNeverAGap is the assertion this whole package exists for.
//
// Every case here is an attempt whose detection status we could not establish.
// If any of them rendered as `missed`, the product would print a fabricated
// coverage gap — telling a customer's detection engineer they failed, on the
// strength of our own inability to ask.
func TestUnknownIsNeverAGap(t *testing.T) {
	for _, tc := range []struct {
		name       string
		detections []pgdb.DetectionResult
	}{
		{"no detection row at all — nobody adjudicated", nil},
		{"a source that could not be reached", []pgdb.DetectionResult{{
			ExploitAttemptID: 1, Verdict: detection.VerdictUnknown,
			QueryStatus: detection.QueryUnreachable, Source: detection.SourceWazuh,
		}}},
		{"a source that errored", []pgdb.DetectionResult{{
			ExploitAttemptID: 1, Verdict: detection.VerdictUnknown,
			QueryStatus: detection.QueryError, Source: detection.SourceWazuh,
		}}},
		{"answered, but the window did not cover the attempt", []pgdb.DetectionResult{{
			ExploitAttemptID: 1, Verdict: detection.VerdictUnknown,
			QueryStatus: detection.QueryAnswered, Source: detection.SourceWazuh,
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := Derive(Facts{
				EngagementID: 1,
				Campaign:     []string{"T1190"},
				Attempts:     []pgdb.ExploitAttempt{executed(1, "T1190")},
				Detections:   tc.detections,
			})
			c := cellFor(t, g, "initial-access", "T1190")
			if c.State == StateMissed {
				t.Fatalf("rendered as MISSED — this manufactures a coverage gap out of our own "+
					"failure to find out: %+v", c)
			}
			if c.State != StateUnknown {
				t.Errorf("state = %q, want %q", c.State, StateUnknown)
			}
			if g.Summary.Missed != 0 {
				t.Errorf("summary counted %d missed, want 0", g.Summary.Missed)
			}
			if g.Summary.Unknown != 1 {
				t.Errorf("summary counted %d unknown, want 1", g.Summary.Unknown)
			}
		})
	}
}

// TestNotAttemptedIsNotAMiss: the customer cannot miss something that never
// happened. Confusing our own coverage gap with theirs is the other direction
// of the same error.
func TestNotAttemptedIsNotAMiss(t *testing.T) {
	g := Derive(Facts{EngagementID: 1, Campaign: []string{"T1190", "T1059"}})
	for _, id := range []string{"T1190", "T1059"} {
		for _, tac := range attck.Tactics(id) {
			if c := cellFor(t, g, tac, id); c.State != StateNotAttempted {
				t.Errorf("%s/%s state = %q, want not_attempted", tac, id, c.State)
			}
		}
	}
	if g.Summary.Missed != 0 || g.Summary.Unknown != 0 {
		t.Errorf("an engagement that ran nothing reports missed=%d unknown=%d, want 0/0",
			g.Summary.Missed, g.Summary.Unknown)
	}
	if g.Summary.NotAttempted != 2 {
		t.Errorf("not_attempted = %d, want 2", g.Summary.NotAttempted)
	}
}

// TestAnEarnedMissIsReported — the constraint must not be so cautious that a
// real gap disappears. This is the cell that sells the product.
func TestAnEarnedMissIsReported(t *testing.T) {
	g := Derive(Facts{
		EngagementID: 1,
		Campaign:     []string{"T1190"},
		Attempts:     []pgdb.ExploitAttempt{executed(1, "T1190")},
		Detections:   []pgdb.DetectionResult{verdict(1, detection.VerdictMissed)},
	})
	if c := cellFor(t, g, "initial-access", "T1190"); c.State != StateMissed {
		t.Fatalf("state = %q, want missed", c.State)
	}
	if g.Summary.Missed != 1 {
		t.Errorf("summary missed = %d, want 1", g.Summary.Missed)
	}
}

// TestStatePrecedence pins the reduction when one technique has several
// attempts with different outcomes.
func TestStatePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		verdicts []string
		want     CellState
	}{
		// A gap is the actionable finding even when most attempts were caught.
		{"one miss among detections", []string{detection.VerdictDetected, detection.VerdictDetected, detection.VerdictMissed}, StateMissed},
		{"partial outranks detected", []string{detection.VerdictDetected, detection.VerdictPartial}, StatePartial},
		// A real detection alongside an unanswered query is still a real
		// detection. Reporting `unknown` here would UNDERSTATE their controls.
		{"detected outranks unknown", []string{detection.VerdictUnknown, detection.VerdictDetected}, StateDetected},
		{"all unknown stays unknown", []string{detection.VerdictUnknown, detection.VerdictUnknown}, StateUnknown},
		{"miss outranks everything", []string{detection.VerdictMissed, detection.VerdictDetected, detection.VerdictPartial}, StateMissed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts []pgdb.ExploitAttempt
			var dets []pgdb.DetectionResult
			for i, v := range tc.verdicts {
				id := int64(i + 1)
				attempts = append(attempts, executed(id, "T1190"))
				dets = append(dets, verdict(id, v))
			}
			g := Derive(Facts{EngagementID: 1, Campaign: []string{"T1190"}, Attempts: attempts, Detections: dets})
			if c := cellFor(t, g, "initial-access", "T1190"); c.State != tc.want {
				t.Errorf("state = %q, want %q (counts %+v)", c.State, tc.want, c.Counts)
			}
		})
	}
}

// TestDisagreeingSourcesTakeTheConservativeReading: a manual "we saw it"
// alongside Wazuh "nothing fired" most likely means the alert never reached the
// manager, which is worth surfacing rather than smoothing over.
func TestDisagreeingSourcesTakeTheConservativeReading(t *testing.T) {
	g := Derive(Facts{
		EngagementID: 1,
		Campaign:     []string{"T1190"},
		Attempts:     []pgdb.ExploitAttempt{executed(1, "T1190")},
		Detections: []pgdb.DetectionResult{
			{ExploitAttemptID: 1, Verdict: detection.VerdictDetected, Source: detection.SourceManual},
			{ExploitAttemptID: 1, Verdict: detection.VerdictMissed, Source: detection.SourceWazuh},
		},
	})
	if c := cellFor(t, g, "initial-access", "T1190"); c.State != StateMissed {
		t.Errorf("state = %q, want missed", c.State)
	}
}

// TestMultiTacticTechniqueRendersInEveryColumn. T1055.011 is
// [privilege-escalation, stealth] after D0's normalization.
func TestMultiTacticTechniqueRendersInEveryColumn(t *testing.T) {
	const id = "T1055.011"
	tactics := attck.Tactics(id)
	if len(tactics) < 2 {
		t.Fatalf("fixture assumption broken: %s has tactics %v", id, tactics)
	}
	g := Derive(Facts{EngagementID: 1, Campaign: []string{id}})

	if len(g.Cells) != len(tactics) {
		t.Fatalf("technique in %d tactics produced %d cells", len(tactics), len(g.Cells))
	}
	for _, tac := range tactics {
		cellFor(t, g, tac, id) // fatals if absent
	}
	// Counted ONCE in the summary despite appearing in several columns.
	if g.Summary.CampaignSize != 1 || g.Summary.NotAttempted != 1 {
		t.Errorf("a multi-tactic technique was double counted: %+v", g.Summary)
	}
}

// TestColumnsAreKillChainOrder: alphabetical is unreadable to a SOC analyst.
func TestColumnsAreKillChainOrder(t *testing.T) {
	g := Derive(Facts{EngagementID: 1})
	want := attck.TacticOrder()
	if len(g.Tactics) != len(want) {
		t.Fatalf("grid has %d columns, want %d", len(g.Tactics), len(want))
	}
	for i, tac := range g.Tactics {
		if tac.Shortname != want[i] {
			t.Errorf("column %d = %q, want %q", i, tac.Shortname, want[i])
		}
		if tac.Name == "" || tac.ID == "" {
			t.Errorf("column %q has no display name or id", tac.Shortname)
		}
	}
	// v19 vocabulary, not the classic 14.
	if g.Tactics[6].Shortname != "stealth" || g.Tactics[7].Shortname != "defense-impairment" {
		t.Errorf("columns 6/7 = %q/%q, want stealth/defense-impairment",
			g.Tactics[6].Shortname, g.Tactics[7].Shortname)
	}
}

// TestNothingIsSilentlyDropped. Attempts outside the campaign and attempts with
// no technique are REPORTED, because a grid that ignored work we did would read
// as "that is everything".
func TestNothingIsSilentlyDropped(t *testing.T) {
	g := Derive(Facts{
		EngagementID: 1,
		Campaign:     []string{"T1190"},
		Attempts: []pgdb.ExploitAttempt{
			executed(1, "T1190"),
			executed(2, "T1059"), // real technique, not in the campaign
			executed(3, ""),      // no technique at all — reachable, see D0's package doc
		},
	})
	if g.Summary.AttemptsOutsideCampaign != 1 {
		t.Errorf("attempts_outside_campaign = %d, want 1", g.Summary.AttemptsOutsideCampaign)
	}
	if g.Summary.AttemptsWithoutTechnique != 1 {
		t.Errorf("attempts_without_technique = %d, want 1", g.Summary.AttemptsWithoutTechnique)
	}
}

// TestDryRunsAreNotScored: a dry run put nothing on the wire, so scoring a
// detection against it would measure the customer's controls on traffic that
// never existed.
func TestDryRunsAreNotScored(t *testing.T) {
	dry := executed(1, "T1190")
	dry.Mode = pgdb.AttemptModeDryRun
	dry.Outcome = pgdb.OutcomePlanned

	g := Derive(Facts{EngagementID: 1, Campaign: []string{"T1190"}, Attempts: []pgdb.ExploitAttempt{dry}})
	if c := cellFor(t, g, "initial-access", "T1190"); c.State != StateNotAttempted {
		t.Errorf("state = %q, want not_attempted — a dry run is not an attempt on the wire", c.State)
	}
}

// TestPlatformFilterScopesTheDenominator: a Windows-only technique must not be
// scored against a Linux-only estate.
func TestPlatformFilterScopesTheDenominator(t *testing.T) {
	// T1055.011 is Windows-only; T1190 covers Linux among others.
	all := Derive(Facts{EngagementID: 1, Campaign: []string{"T1055.011", "T1190"}})
	if all.Summary.CampaignSize != 2 {
		t.Fatalf("unfiltered campaign = %d, want 2", all.Summary.CampaignSize)
	}
	linux := Derive(Facts{
		EngagementID: 1, Campaign: []string{"T1055.011", "T1190"}, Platforms: []string{"Linux"},
	})
	if linux.Summary.CampaignSize != 1 {
		t.Errorf("linux-scoped campaign = %d, want 1 (%v)", linux.Summary.CampaignSize, linux.Techniques)
	}
	if len(linux.Techniques) == 1 && linux.Techniques[0].ID != "T1190" {
		t.Errorf("wrong technique survived the filter: %s", linux.Techniques[0].ID)
	}
}

// TestEmptyCampaignDoesNotFallBackToEverything: silently substituting all 858
// techniques would change what every number on the page means.
func TestEmptyCampaignDoesNotFallBackToEverything(t *testing.T) {
	g := Derive(Facts{EngagementID: 1, Attempts: []pgdb.ExploitAttempt{executed(1, "T1190")}})
	if g.Summary.CampaignSize != 0 || len(g.Cells) != 0 {
		t.Errorf("an empty campaign produced %d cells over %d techniques", len(g.Cells), g.Summary.CampaignSize)
	}
	// The attempt is still reported rather than vanishing.
	if g.Summary.AttemptsOutsideCampaign != 1 {
		t.Errorf("attempts_outside_campaign = %d, want 1", g.Summary.AttemptsOutsideCampaign)
	}
	// It must still render: the columns exist even with nothing in them.
	if len(g.Tactics) == 0 {
		t.Error("no tactic columns — the page would render blank")
	}
}

// TestInvalidTechniquesAreDropped: the campaign store validates, but a grid is
// library code in a request path and must not render a row it cannot place.
func TestInvalidTechniquesAreDropped(t *testing.T) {
	g := Derive(Facts{EngagementID: 1, Campaign: []string{"T9999", "nonsense", "", "T1190", "t1190"}})
	if g.Summary.CampaignSize != 1 {
		t.Errorf("campaign_size = %d, want 1 (invalid dropped, duplicate normalized)", g.Summary.CampaignSize)
	}
}

// TestDerivationIsDeterministic is the acceptance criterion: the same rows
// always yield a byte-identical grid, whatever order they arrived in.
func TestDerivationIsDeterministic(t *testing.T) {
	facts := Facts{
		EngagementID: 1,
		Campaign:     []string{"T1059", "T1190", "T1055.011"},
		Attempts: []pgdb.ExploitAttempt{
			executed(3, "T1190"), executed(1, "T1059"), executed(2, "T1190"),
		},
		Detections: []pgdb.DetectionResult{
			verdict(2, detection.VerdictMissed), verdict(1, detection.VerdictDetected),
		},
	}
	first, err := json.Marshal(Derive(facts))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Reversed input, same facts.
	shuffled := facts
	shuffled.Campaign = []string{"T1055.011", "T1190", "T1059"}
	shuffled.Attempts = []pgdb.ExploitAttempt{executed(2, "T1190"), executed(3, "T1190"), executed(1, "T1059")}
	shuffled.Detections = []pgdb.DetectionResult{verdict(1, detection.VerdictDetected), verdict(2, detection.VerdictMissed)}

	second, err := json.Marshal(Derive(shuffled))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(first) != string(second) {
		t.Errorf("derivation is order-dependent:\n%s\n%s", first, second)
	}
}

// TestGridCarriesItsProvenance: two grids are only comparable if the dataset
// version matches, and the determinism claim is only worth something if the
// reader knows it is being made.
func TestGridCarriesItsProvenance(t *testing.T) {
	g := Derive(Facts{EngagementID: 1})
	if g.DatasetVersion != attck.DatasetVersion {
		t.Errorf("dataset_version = %q, want %q", g.DatasetVersion, attck.DatasetVersion)
	}
	if g.Notice == "" {
		t.Error("the grid states no determinism notice")
	}
}

func TestPlannedVersusObserved(t *testing.T) {
	g := Derive(Facts{
		EngagementID: 1,
		Campaign:     []string{"T1190", "T1110", "T1059"},
		Planned:      []string{"t1190", "T1110"},
		Attempts:     []pgdb.ExploitAttempt{executed(1, "T1190")},
	})
	if g.Summary.Planned != 2 || g.Summary.PlannedNotAttempted != 1 {
		t.Errorf("summary = %+v, want 2 planned, 1 of them not attempted", g.Summary)
	}
	planned := map[string]bool{}
	for _, tech := range g.Techniques {
		planned[tech.ID] = tech.Planned
	}
	if !planned["T1190"] || !planned["T1110"] || planned["T1059"] {
		t.Errorf("technique planned flags = %v", planned)
	}
	for _, c := range g.Cells {
		if c.Planned != planned[c.ATTCKTechniqueID] {
			t.Errorf("cell %s/%s planned = %v", c.Tactic, c.ATTCKTechniqueID, c.Planned)
		}
	}
}
