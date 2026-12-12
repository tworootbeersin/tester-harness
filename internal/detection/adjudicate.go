package detection

import (
	"fmt"
	"time"
)

type Result struct {
	Verdict     string
	QueryStatus string
	QueryError  string

	WindowFrom time.Time
	WindowTo   time.Time

	AlertRef      string
	AlertSeverity string
	AlertCount    int
	ObservedAt    time.Time

	SourceVersion string

	Reason string
}

func Adjudicate(q Query, ans Answer, err error) Result {
	res := Result{
		Verdict:       VerdictUnknown,
		QueryStatus:   ans.Status,
		QueryError:    ans.Err,
		WindowFrom:    ans.CoveredFrom,
		WindowTo:      ans.CoveredTo,
		SourceVersion: ans.SourceVersion,
	}

	if err != nil {
		res.QueryStatus = QueryUnreachable
		res.QueryError = err.Error()
		res.Reason = "the detection source could not be queried, so nothing can be concluded about " +
			"whether this was detected"
		return res.withoutAlerts()
	}
	if ans.Status != QueryAnswered {
		if res.QueryStatus == "" {
			res.QueryStatus = QueryError
		}
		if res.QueryError == "" {
			res.QueryError = "the source reported it could not answer"
		}
		res.Reason = "the detection source did not answer (" + res.QueryStatus + "), so the absence of " +
			"an alert means nothing"
		return res.withoutAlerts()
	}

	if ans.CoveredFrom.IsZero() || ans.CoveredTo.IsZero() {
		res.Reason = "the source answered but did not say which window it covered, so a miss cannot be " +
			"distinguished from a query that looked in the wrong place"
		return res.withoutAlerts()
	}
	if q.AttemptExecutedAt.Before(ans.CoveredFrom) || q.AttemptExecutedAt.After(ans.CoveredTo) {
		res.Reason = fmt.Sprintf(
			"the source covered %s–%s, which does not contain the attempt at %s; a miss cannot be "+
				"concluded from a window that does not include what we did",
			ans.CoveredFrom.UTC().Format(time.RFC3339),
			ans.CoveredTo.UTC().Format(time.RFC3339),
			q.AttemptExecutedAt.UTC().Format(time.RFC3339))
		return res.withoutAlerts()
	}

	if len(ans.Alerts) == 0 {
		res.Verdict = VerdictMissed
		res.Reason = "the source was queried over a window covering the attempt and reported no alerts"
		return res.withoutAlerts()
	}

	first := earliest(ans.Alerts)
	res.AlertCount = len(ans.Alerts)
	res.AlertRef = first.Ref
	res.AlertSeverity = first.Severity
	res.ObservedAt = first.ObservedAt

	if first.Ref == "" {
		res.Verdict = VerdictPartial
		res.Reason = "an alert fired in the window but the source returned no reference for it, so the " +
			"detection cannot be cited"
		return res
	}
	if !first.Exact {
		res.Verdict = VerdictPartial
		res.Reason = "an alert fired in the window on this asset, but the correlation rests on time and " +
			"host alone and may be ambient noise rather than a detection of this technique"
		return res
	}

	res.Verdict = VerdictDetected
	res.Reason = "the source reported an alert correlated to this attempt on an artifact we control"
	return res
}

func (r Result) withoutAlerts() Result {
	r.AlertRef = ""
	r.AlertSeverity = ""
	r.AlertCount = 0
	r.ObservedAt = time.Time{}
	if r.QueryStatus != QueryAnswered {

		r.WindowFrom = time.Time{}
		r.WindowTo = time.Time{}
	}
	return r
}

func earliest(alerts []Alert) Alert {
	best := alerts[0]
	for _, a := range alerts[1:] {
		if best.ObservedAt.IsZero() || (!a.ObservedAt.IsZero() && a.ObservedAt.Before(best.ObservedAt)) {
			best = a
		}
	}
	return best
}
