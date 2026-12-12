// Package detection adjudicates whether an exploit attempt was caught by the
// defender. A Source — manual operator entry, or a Wazuh SIEM — answers a Query
// about alerts for a given asset, ATT&CK technique and time window, and
// Adjudicate maps that Answer to a verdict (detected, missed, partial or
// unknown), where "unknown" means the source could not be queried over the
// window and is never scored as a miss.
package detection

import (
	"context"
	"time"
)

const (
	VerdictUnknown = "unknown"

	VerdictDetected = "detected"

	VerdictMissed = "missed"

	VerdictPartial = "partial"
)

const (
	QueryAnswered    = "answered"
	QueryUnreachable = "unreachable"
	QueryError       = "error"
)

const (
	SourceManual = "manual"
	SourceWazuh  = "wazuh"
)

type Query struct {
	Asset string

	ATTCKTechniqueID string

	From time.Time
	To   time.Time

	AttemptExecutedAt time.Time

	CorrelationSalt string

	SaltPlanted bool
}

type Alert struct {
	Ref string

	Severity string

	ObservedAt time.Time

	Exact bool
}

type Answer struct {
	Status string

	Err string

	CoveredFrom time.Time
	CoveredTo   time.Time

	Alerts []Alert

	SourceVersion string
}

type Source interface {
	Name() string

	Query(ctx context.Context, q Query) (Answer, error)
}
