package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"tester-harness/internal/events"

	"github.com/jackc/pgx/v5"
)

var (
	// ErrEngagementHeld is a hold on an engagement already on hold.
	ErrEngagementHeld = errors.New("is already on hold")
	// ErrEngagementNotHeld is a release of an engagement not on hold.
	ErrEngagementNotHeld = errors.New("is not on hold")
)

// updateOpen applies set to an open (planned or in-progress) engagement that
// matches cond, and returns it. When nothing matched it reports why: not
// found, finished, or (held reports the engagement's hold) the condition.
func (e *Engagements) updateOpen(ctx context.Context, id int64, set, cond string, onMismatch func(Engagement) error,
	audit func(Engagement) []events.ActivityEvent, args ...any) (Engagement, error) {
	if e == nil {
		return Engagement{}, errors.New("engagements store: postgres not configured")
	}
	all := append([]any{id}, args...)
	q := fmt.Sprintf(`
		WITH updated AS (
			UPDATE harness.engagements SET %s
			WHERE id = $1 AND status IN ('planned', 'in_progress') AND %s
			RETURNING *
		)
		SELECT %s FROM updated e LEFT JOIN harness.targets t ON t.id = e.target_id`,
		set, cond, engagementSelectColumns)
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		return Engagement{}, fmt.Errorf("begin engagement %d change: %w", id, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var out Engagement
	err = scanEngagement(tx.QueryRow(ctx, q, all...), &out)
	if err == nil {
		if audit != nil {
			if out.Audited, err = recordAudit(ctx, tx, audit(out)); err != nil {
				return Engagement{}, err
			}
		}
		return out, tx.Commit(ctx)
	}
	_ = tx.Rollback(ctx)
	if !errors.Is(err, pgx.ErrNoRows) {
		return Engagement{}, fmt.Errorf("update engagement %d: %w", id, err)
	}
	cur, gerr := e.Get(ctx, id)
	if gerr != nil {
		return Engagement{}, gerr
	}
	if cur.Status != EngagementPlanned && cur.Status != EngagementInProgress {
		return Engagement{}, fmt.Errorf("engagement %d %w (status %s)", id, ErrEngagementFinished, cur.Status)
	}
	return Engagement{}, onMismatch(cur)
}

// Hold puts an open engagement on hold: nothing new that reaches the target
// starts until it is released.
// audit builds the events that record it, written in the same transaction,
// as for Release and Abort.
func (e *Engagements) Hold(ctx context.Context, id int64, reason, by string, audit func(Engagement) []events.ActivityEvent) (Engagement, error) {
	return e.updateOpen(ctx, id, `held_at = now(), hold_reason = $2, held_by = $3`, `held_at IS NULL`,
		func(Engagement) error { return fmt.Errorf("engagement %d %w", id, ErrEngagementHeld) },
		audit, strings.TrimSpace(reason), strings.TrimSpace(by))
}

// Release lifts the hold on an open engagement.
func (e *Engagements) Release(ctx context.Context, id int64, audit func(Engagement) []events.ActivityEvent) (Engagement, error) {
	return e.updateOpen(ctx, id, `held_at = NULL, hold_reason = '', held_by = ''`, `held_at IS NOT NULL`,
		func(Engagement) error { return fmt.Errorf("engagement %d %w", id, ErrEngagementNotHeld) }, audit)
}

// Abort ends an open engagement as aborted, lifts any hold and appends who
// aborted it and why to its notes.
func (e *Engagements) Abort(ctx context.Context, id int64, reason, by string, audit func(Engagement) []events.ActivityEvent) (Engagement, error) {
	note := "Aborted by " + strings.TrimSpace(by)
	if r := strings.TrimSpace(reason); r != "" {
		note += ": " + r
	}
	return e.updateOpen(ctx, id,
		`status = 'aborted', finished_at = now(), held_at = NULL, hold_reason = '', held_by = '',
		 notes = COALESCE(NULLIF(notes, '') || E'\n\n', '') || $2`,
		`TRUE`, func(Engagement) error { return fmt.Errorf("abort engagement %d: no row updated", id) }, audit, note)
}
