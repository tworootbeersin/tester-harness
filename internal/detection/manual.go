package detection

import (
	"context"
	"errors"
	"time"
)

type Manual struct {
	Adjudication ManualAdjudication
}

type ManualAdjudication struct {
	Detected bool

	AlertRef   string
	Severity   string
	ObservedAt time.Time

	Ambiguous bool

	By string
}

var ErrManualNeedsAlertRef = errors.New("detection: a manual 'detected' verdict must cite an alert reference")

func (Manual) Name() string { return SourceManual }

func (m Manual) Query(_ context.Context, q Query) (Answer, error) {
	if m.Adjudication.Detected && m.Adjudication.AlertRef == "" {
		return Answer{Status: QueryError, Err: ErrManualNeedsAlertRef.Error()}, ErrManualNeedsAlertRef
	}

	ans := Answer{
		Status:        QueryAnswered,
		CoveredFrom:   q.AttemptExecutedAt,
		CoveredTo:     q.AttemptExecutedAt,
		SourceVersion: "human",
	}
	if !m.Adjudication.Detected {

		return ans, nil
	}

	observed := m.Adjudication.ObservedAt
	if observed.IsZero() {
		observed = q.AttemptExecutedAt
	}
	ans.Alerts = []Alert{{
		Ref:        m.Adjudication.AlertRef,
		Severity:   m.Adjudication.Severity,
		ObservedAt: observed,
		Exact:      !m.Adjudication.Ambiguous,
	}}
	return ans, nil
}
