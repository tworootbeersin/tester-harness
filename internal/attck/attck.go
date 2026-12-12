// Package attck is the harness's embedded, read-only ATT&CK Enterprise catalogue
// (dataset version 19.2). It validates and normalizes technique IDs (T1234 /
// T1234.001), resolves their names, tactics and platforms, and exposes the
// ordered tactic axis used by coverage reporting; the dataset itself is
// generated and embedded.
package attck

import (
	"fmt"
	"regexp"
	"strings"
)

type technique struct {
	Name       string
	Deprecated bool
	Tactics    []string
	Platforms  []string
}

type tactic struct {
	ID        string
	Shortname string
	Name      string
}

var legacyTactics = map[string]string{
	"defense-evasion": "stealth",
}

var idPattern = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

func Normalize(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

func Valid(id string) bool {
	_, ok := techniques[Normalize(id)]
	return ok
}

func Name(id string) (string, bool) {
	t, ok := techniques[Normalize(id)]
	return t.Name, ok
}

func Validate(id string) (string, error) {
	n := Normalize(id)
	if n == "" {
		return "", nil
	}
	if !idPattern.MatchString(n) {
		return "", fmt.Errorf("attck: %q is not a technique ID (expected T1234 or T1234.001)", id)
	}
	if _, ok := techniques[n]; !ok {
		return "", fmt.Errorf("attck: %s is not a known ATT&CK Enterprise technique (catalogue v%s)", n, DatasetVersion)
	}
	return n, nil
}

func Tactics(id string) []string {
	t, ok := techniques[Normalize(id)]
	if !ok {
		return nil
	}
	return append([]string(nil), t.Tactics...)
}

func Platforms(id string) []string {
	t, ok := techniques[Normalize(id)]
	if !ok {
		return nil
	}
	return append([]string(nil), t.Platforms...)
}

func TacticOrder() []string {
	out := make([]string, 0, len(tacticAxis))
	for _, t := range tacticAxis {
		out = append(out, t.Shortname)
	}
	return out
}

func TacticName(shortname string) (string, bool) {
	n := NormalizeTactic(shortname)
	for _, t := range tacticAxis {
		if t.Shortname == n {
			return t.Name, true
		}
	}
	return "", false
}

func TacticID(shortname string) (string, bool) {
	n := NormalizeTactic(shortname)
	for _, t := range tacticAxis {
		if t.Shortname == n {
			return t.ID, true
		}
	}
	return "", false
}

func NormalizeTactic(shortname string) string {
	n := strings.ToLower(strings.TrimSpace(shortname))
	if cur, ok := legacyTactics[n]; ok {
		return cur
	}
	return n
}
