package builtin

import (
	"context"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
)

const attemptWindow = 5 * time.Minute

func adjudicateAttempt(
	ctx context.Context,
	store *pgdb.DetectionResults,
	src detection.Source,
	att pgdb.ExploitAttempt,
	adjudicatedBy string,
) (pgdb.DetectionResult, error) {
	if store == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no store configured")
	}
	if src == nil {
		return pgdb.DetectionResult{}, fmt.Errorf("detection: no source configured")
	}

	executedAt := att.ExecutedAt()
	q := detection.Query{
		Asset:             att.TargetAsset,
		ATTCKTechniqueID:  att.ATTCKTechniqueID,
		From:              executedAt.Add(-attemptWindow),
		To:                executedAt.Add(attemptWindow),
		AttemptExecutedAt: executedAt,

		CorrelationSalt: att.CorrelationSalt,
		SaltPlanted:     att.SaltPlanted,
	}

	ans, qErr := src.Query(ctx, q)
	res := detection.Adjudicate(q, ans, qErr)

	in := pgdb.RecordDetectionInput{
		EngagementID:      att.EngagementID,
		ExploitAttemptID:  att.ID,
		AttemptExecutedAt: executedAt,
		ATTCKTechniqueID:  att.ATTCKTechniqueID,
		Source:            src.Name(),
		SourceVersion:     res.SourceVersion,
		Verdict:           res.Verdict,
		QueryStatus:       res.QueryStatus,
		QueryError:        res.QueryError,
		AlertRef:          res.AlertRef,
		AlertSeverity:     res.AlertSeverity,
		AlertCount:        res.AlertCount,
		AdjudicatedBy:     adjudicatedBy,
		Notes:             res.Reason,
	}
	if !res.WindowFrom.IsZero() {
		from := res.WindowFrom
		in.QueryWindowFrom = &from
	}
	if !res.WindowTo.IsZero() {
		to := res.WindowTo
		in.QueryWindowTo = &to
	}
	if !res.ObservedAt.IsZero() {
		obs := res.ObservedAt
		in.ObservedAt = &obs
	}

	return store.Record(ctx, in)
}
