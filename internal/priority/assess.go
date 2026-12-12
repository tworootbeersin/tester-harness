package priority

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/assets"
	"tester-harness/internal/cvss"
	"tester-harness/internal/proof"
)

// Signals is what is known about a finding when its inputs are read.
type Signals struct {
	// CVSSVector and CVSSScore are as stored on the finding; either may be
	// absent.
	CVSSVector string
	CVSSScore  *float64
	// Proofs are the finding's exploit attempts that succeeded.
	Proofs []Proof
	// PoCModules are exploit-catalogue modules that name one of the
	// finding's CVEs.
	PoCModules []string
	// Asset is the operator-declared class the finding's asset resolved to.
	Asset assets.Resolution
	// KnownExploited are the finding's CVEs a known-exploited catalogue
	// lists: exploited in the wild.
	KnownExploited []KnownExploited
}

// KnownExploited is a CVE a known-exploited catalogue lists, and since when.
type KnownExploited struct {
	CVE   string
	Added string
}

// Proof is a succeeded exploit attempt and the success predicate that held.
type Proof struct {
	AttemptID int64
	// Predicate is the attempt's predicate kind, empty if it was not recorded.
	Predicate proof.Kind
}

// Assessment is the inputs read from a finding's signals and the basis of
// each.
type Assessment struct {
	Inputs Inputs `json:"inputs"`
	Basis  Basis  `json:"basis"`
	// Score says whether the finding's CVSS score agrees with its vector. The
	// score never feeds Inputs: impact and automatable are read from the
	// vector's metrics.
	Score ScoreCheck `json:"score_check"`
}

// Basis says what each input was read from, or why it is Unknown.
type Basis struct {
	Exploitation string `json:"exploitation"`
	Automatable  string `json:"automatable"`
	Impact       string `json:"impact"`
	Asset        string `json:"asset"`
}

// ScoreStatus is the result of checking a finding's CVSS score.
type ScoreStatus string

// Score statuses.
const (
	ScoreNotGiven     ScoreStatus = "not_given"    // the finding has no score
	ScoreConsistent   ScoreStatus = "consistent"   // the score is its vector's base score
	ScoreInconsistent ScoreStatus = "inconsistent" // the vector's base score is different
	ScoreUnverified   ScoreStatus = "unverified"   // the score cannot be checked
)

// ScoreCheck is a ScoreStatus and the reason for it.
type ScoreCheck struct {
	Status ScoreStatus `json:"status"`
	Reason string      `json:"reason"`
}

// Assess reads a finding's inputs from its signals. Exploitation is proven
// when a succeeded attempt held a strong predicate, and poc when one held a
// weaker one or the exploit catalogue has a module for the finding's CVE.
// Impact is total when an attempt opened a session or the CVSS vector rates
// confidentiality, integrity and availability all high. Automatable follows
// the vector. Asset is the operator-declared class of the affected asset,
// Unknown when none matches: the harness never guesses what an asset is
// worth. Anything that cannot be read is Unknown, and its basis says why.
func Assess(s Signals) Assessment {
	proofs := slices.Clone(s.Proofs)
	slices.SortFunc(proofs, func(a, b Proof) int { return cmp.Compare(a.AttemptID, b.AttemptID) })

	var vec cvss.Vector
	var vecErr error
	if strings.TrimSpace(s.CVSSVector) != "" {
		vec, vecErr = cvss.Parse(s.CVSSVector)
	}
	v := vector{given: strings.TrimSpace(s.CVSSVector) != "", parsed: vec, err: vecErr}

	var a Assessment
	a.Inputs.Exploitation, a.Basis.Exploitation = exploitation(s.KnownExploited, proofs, s.PoCModules)
	a.Inputs.Impact, a.Basis.Impact = impact(proofs, v)
	a.Inputs.Automatable, a.Basis.Automatable = automatable(v)
	a.Inputs.Asset, a.Basis.Asset = asset(s.Asset)
	a.Score = checkScore(s.CVSSScore, v)
	return a
}

// criticalities maps an operator-declared criticality to the asset value.
var criticalities = map[assets.Criticality]Asset{
	assets.CrownJewel: AssetCritical, assets.High: AssetHigh, assets.Normal: AssetNormal, assets.Low: AssetLow,
}

func asset(r assets.Resolution) (Asset, string) {
	v, ok := criticalities[r.Class.Criticality]
	if !r.Known || !ok {
		return Unknown, "unclassified: no operator-declared asset class matches"
	}
	return v, fmt.Sprintf("operator-declared %s (%s)", r.Class.Criticality, r.MatchedBy)
}

// vector is a finding's CVSS vector as read: absent, unreadable or parsed.
type vector struct {
	given  bool
	parsed cvss.Vector
	err    error
}

// unreadable returns the basis of an input that needs a vector it does not
// have, or "" when the vector was read.
func (v vector) unreadable() string {
	switch {
	case !v.given:
		return "no CVSS vector"
	case v.err != nil:
		return "CVSS vector not readable: " + v.err.Error()
	}
	return ""
}

func exploitation(known []KnownExploited, proofs []Proof, modules []string) (Exploitation, string) {
	// Exploitation in the wild outranks a proof of our own.
	if len(known) > 0 {
		k := slices.MinFunc(known, func(a, b KnownExploited) int { return cmp.Compare(a.CVE, b.CVE) })
		basis := k.CVE + " is listed as known exploited"
		if k.Added != "" {
			basis += " (added " + k.Added + ")"
		}
		return ExploitationActive, basis
	}
	if len(proofs) > 0 {
		best := proofs[0]
		for _, p := range proofs[1:] {
			if strength(p.Predicate) > strength(best.Predicate) {
				best = p
			}
		}
		switch best.Predicate.Strength() {
		case proof.StrengthStrong:
			return ExploitationProven, fmt.Sprintf("attempt #%d held its %s predicate (strong proof)", best.AttemptID, best.Predicate)
		case proof.StrengthModerate:
			return ExploitationPoC, fmt.Sprintf("attempt #%d held its %s predicate (moderate proof)", best.AttemptID, best.Predicate)
		}
		if best.Predicate == proof.KindNone {
			return ExploitationPoC, fmt.Sprintf("attempt #%d succeeded but its predicate was not recorded", best.AttemptID)
		}
		return ExploitationPoC, fmt.Sprintf("attempt #%d succeeded but its predicate %q is not a known kind", best.AttemptID, best.Predicate)
	}
	if mods := sortedUnique(modules); len(mods) > 0 {
		return ExploitationPoC, "the exploit catalogue has a module for its CVE: " + summarize(mods)
	}
	return Unknown, "no succeeded exploit attempt, no catalogue module for its CVEs and no known-exploited data"
}

func strength(k proof.Kind) int {
	switch k.Strength() {
	case proof.StrengthStrong:
		return 2
	case proof.StrengthModerate:
		return 1
	}
	return 0
}

func impact(proofs []Proof, v vector) (Impact, string) {
	for _, p := range proofs {
		if p.Predicate == proof.KindSessionOpened {
			return ImpactTotal, fmt.Sprintf("attempt #%d opened a session on the target", p.AttemptID)
		}
	}
	if why := v.unreadable(); why != "" {
		return Unknown, why
	}
	names := [3]string{"C", "I", "A"}
	if v.parsed.Version() == cvss.V40 {
		names = [3]string{"VC", "VI", "VA"}
	}
	var metrics []string
	allHigh := true
	for _, n := range names {
		val := v.parsed.Metric(n)
		metrics = append(metrics, n+":"+val)
		allHigh = allHigh && val == "H"
	}
	if allHigh {
		return ImpactTotal, "CVSS " + strings.Join(metrics, "/")
	}
	return ImpactPartial, "CVSS " + strings.Join(metrics, "/") + " (total needs all three high)"
}

func automatable(v vector) (Automatable, string) {
	if why := v.unreadable(); why != "" {
		return Unknown, why
	}
	need := []string{"AV:N", "AC:L", "PR:N", "UI:N"}
	if v.parsed.Version() == cvss.V40 {
		switch v.parsed.Metric("AU") {
		case "Y":
			return AutomatableYes, "CVSS AU:Y"
		case "N":
			return AutomatableNo, "CVSS AU:N"
		}
		need = []string{"AV:N", "AC:L", "AT:N", "PR:N", "UI:N"}
	}
	var against []string
	for _, m := range need {
		name, want, _ := strings.Cut(m, ":")
		if got := v.parsed.Metric(name); got != want {
			against = append(against, name+":"+got)
		}
	}
	if len(against) == 0 {
		return AutomatableYes, "CVSS " + strings.Join(need, "/")
	}
	return AutomatableNo, "CVSS " + strings.Join(against, "/") + " (automatable needs " + strings.Join(need, "/") + ")"
}

func checkScore(score *float64, v vector) ScoreCheck {
	if score == nil {
		return ScoreCheck{Status: ScoreNotGiven, Reason: "no CVSS score"}
	}
	if why := v.unreadable(); why != "" {
		return ScoreCheck{Status: ScoreUnverified, Reason: why}
	}
	c := v.parsed.CheckScore(*score)
	switch {
	case c.Consistent:
		return ScoreCheck{Status: ScoreConsistent, Reason: fmt.Sprintf("%.1f is the vector's base score", c.Computed)}
	case c.Verified:
		return ScoreCheck{Status: ScoreInconsistent, Reason: c.Reason}
	}
	return ScoreCheck{Status: ScoreUnverified, Reason: c.Reason}
}

func sortedUnique(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
