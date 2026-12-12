package preflight

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/config"
)

// checkOperatorSignature reports what can put Rules of Engagement in force:
// only a signature by an enrolled operator key (REQUIRE_OPERATOR_SIGNATURE),
// or also a typed name under the admin token. activeKeys counts the enrolled,
// active keys of enabled operators and is called only when signatures are
// required.
func checkOperatorSignature(ctx context.Context, requireRoE, requireSignature bool, activeKeys func(context.Context) (int, error)) Check {
	const name = "operator-signature"
	if !requireSignature {
		if requireRoE {
			return Check{
				Name:   name,
				Status: StatusWarn,
				Detail: "REQUIRE_ROE is set without REQUIRE_OPERATOR_SIGNATURE: a typed name under the admin token can put Rules of Engagement in force, attest client authorizations and decide held actions",
				Remedy: "enrol operator keys, then set REQUIRE_OPERATOR_SIGNATURE=true",
			}
		}
		return Check{Name: name, Status: StatusOK, Detail: "REQUIRE_OPERATOR_SIGNATURE is off: RoE sign-offs, client authorizations and approval decisions may be attested (unsigned)"}
	}
	n, err := activeKeys(ctx)
	switch {
	case err != nil:
		return Check{
			Name:   name,
			Status: StatusWarn,
			Detail: "REQUIRE_OPERATOR_SIGNATURE is set, but enrolled operator keys could not be counted: " + scrubSecrets(err.Error()),
			Remedy: "check the database is reachable and migrated",
		}
	case n == 0:
		return Check{
			Name:   name,
			Status: StatusWarn,
			Detail: "REQUIRE_OPERATOR_SIGNATURE is set but no enabled operator has an active key, so no Rules of Engagement can be signed, no authorization attested and no held action decided",
			Remedy: "create an operator and enrol a key: POST /api/operators, then POST /api/operators/{id}/keys",
		}
	}
	return Check{Name: name, Status: StatusOK, Detail: fmt.Sprintf("only an operator signature puts Rules of Engagement in force, attests an authorization or decides a held action (%d active key(s))", n)}
}

// countActiveOperatorKeys counts the active keys of enabled operators.
func countActiveOperatorKeys(cfg *config.Config) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		dsn := resolveDSN(cfg)
		if dsn == "" {
			return 0, fmt.Errorf("no DSN configured")
		}
		cctx, cancel := context.WithTimeout(ctx, dbCheckTimeout)
		defer cancel()
		conn, err := pgx.Connect(cctx, dsn)
		if err != nil {
			return 0, err
		}
		defer func() { _ = conn.Close(cctx) }()
		var n int
		err = conn.QueryRow(cctx, `SELECT count(*) FROM harness.operator_keys k
			JOIN harness.operators o ON o.id = k.operator_id
			WHERE k.revoked_at IS NULL AND o.disabled_at IS NULL`).Scan(&n)
		return n, err
	}
}
