package cve

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/vercmp"
)

type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Published string   `json:"published"`
	Modified  string   `json:"modified"`
	Withdrawn string   `json:"withdrawn"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Type   string         `json:"type"`
			Events []vercmp.Event `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
}

// parseOSV reads an OSV record. Its CVE is its id, or the first CVE among
// its aliases. A range is read from its events (ECOSYSTEM and SEMVER; a GIT
// range names commits, not versions), or from the versions it lists.
func parseOSV(raw json.RawMessage) (Record, bool, error) {
	var o osvRecord
	if err := json.Unmarshal(raw, &o); err != nil {
		return Record{}, false, fmt.Errorf("osv: %w", err)
	}
	id := ""
	for _, a := range append([]string{o.ID}, o.Aliases...) {
		if cveID.MatchString(a) {
			id = a
			break
		}
	}
	if id == "" || o.Withdrawn != "" {
		return Record{}, false, nil
	}
	summary := o.Summary
	if summary == "" {
		summary = o.Details
	}
	rec := Record{ID: id, SourceID: o.ID, Summary: summarize(summary), Published: parseTime(o.Published), Modified: parseTime(o.Modified)}
	for _, s := range o.Severity {
		if strings.HasPrefix(s.Type, "CVSS_") && s.Score != "" {
			rec.Severities = append(rec.Severities, Severity{Kind: strings.ToLower(s.Type), Vector: s.Score, Score: scoreOf(s.Score)})
		}
	}
	for _, a := range o.Affected {
		name := strings.TrimSpace(a.Package.Name)
		if name == "" {
			continue
		}
		var alts []string
		for _, r := range a.Ranges {
			if r.Type != "ECOSYSTEM" && r.Type != "SEMVER" {
				continue
			}
			rng, err := vercmp.FromEvents(r.Events)
			if err != nil {
				rec.Unordered++
				continue
			}
			alts = append(alts, rng.String())
		}
		if len(alts) == 0 && len(a.Ranges) == 0 {
			for _, v := range a.Versions {
				if _, err := vercmp.Parse(v); err != nil {
					rec.Unordered++
					continue
				}
				alts = append(alts, "= "+v)
			}
		}
		if len(alts) == 0 {
			continue
		}
		slices.Sort(alts)
		rec.Affected = append(rec.Affected, Affected{Product: name, Ecosystem: a.Package.Ecosystem,
			Constraint: strings.Join(slices.Compact(alts), " || ")})
	}
	return rec, true, nil
}
