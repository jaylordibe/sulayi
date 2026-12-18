package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/check"
	"github.com/jaylordibe/sulayi/internal/identity"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// The ledger gained a second dimension in M1. The headline counts must keep
// meaning "checks against operations", or configuring an identity would inflate
// the number of checks a run claims to have executed.
func TestCountersIgnoreTheIdentityDimension(t *testing.T) {
	res := Result{Coverage: []model.CoverageEntry{
		{Dimension: DimensionOperation, Disposition: model.DispositionExecuted},
		{Dimension: DimensionOperation, Disposition: model.DispositionBlocked},
		// Cross-owner work is assessment and must be counted: a run that
		// probed a boundary has not "executed no checks".
		{Dimension: DimensionOwnership, Disposition: model.DispositionExecuted},
		{Dimension: DimensionOwnership, Disposition: model.DispositionBlocked},
		// Cross-role work is assessment as well: a route probed as a role the
		// declared rule does not allow.
		{Dimension: DimensionRole, Disposition: model.DispositionExecuted},
		{Dimension: DimensionRole, Disposition: model.DispositionBlocked},
		// External engine work is assessment too: an engine that failed is
		// blocked work against the target, and a summary that omits it reads
		// as cleaner than the run was.
		{Dimension: scanner.DimensionEngine, Disposition: model.DispositionExecuted},
		{Dimension: scanner.DimensionEngine, Disposition: model.DispositionBlocked},
		// Identity rows are preconditions and must not be.
		{Dimension: DimensionIdentity, Disposition: model.DispositionExecuted},
		{Dimension: DimensionIdentity, Disposition: model.DispositionBlocked},
	}}
	if got := res.ExecutedCount(); got != 4 {
		t.Errorf("ExecutedCount = %d, want 4", got)
	}
	if got := res.BlockedCount(); got != 4 {
		t.Errorf("BlockedCount = %d, want 4", got)
	}
}

// A run that confirmed a cross-owner finding must never also say it executed
// nothing. The two statements together are worse than either alone.
func TestARunWithOwnershipFindingsIsNotReportedAsHavingExecutedNothing(t *testing.T) {
	res := Result{Coverage: []model.CoverageEntry{
		{Dimension: DimensionOwnership, Subject: "GET /a", ResourceID: "r1",
			Disposition: model.DispositionExecuted},
	}}
	if res.ExecutedCount() == 0 {
		t.Fatal("a run that probed an ownership boundary reported executing no checks")
	}
}

// The same contradiction for cross-role work: Juice Shop's only executed work
// was two cross-role probes, both confirmed, and the run said it executed
// nothing and exited as if it had.
func TestARunWithOnlyCrossRoleWorkIsNotReportedAsHavingExecutedNothing(t *testing.T) {
	res := Result{Coverage: []model.CoverageEntry{
		{Dimension: DimensionRole, Subject: "GET /a", IdentityID: "jim",
			Disposition: model.DispositionExecuted},
	}}
	if res.ExecutedCount() == 0 {
		t.Fatal("a run that probed a role boundary reported executing no checks")
	}
}

func TestIdentityCoverageRows(t *testing.T) {
	past := time.Unix(1000, 0)
	tests := []struct {
		name        string
		status      identity.Status
		disposition model.Disposition
		cause       model.BlockedCause
		mentions    string
	}{
		{
			name:        "credential could not be resolved",
			status:      identity.Status{ID: "admin", Usable: false, Source: "environment variable X", Problem: "X is not set"},
			disposition: model.DispositionBlocked,
			cause:       model.CauseMissingIdentity,
			mentions:    "environment variable X",
		},
		{
			name:        "identity rejected by the target",
			status:      identity.Status{ID: "admin", Usable: true, Monitored: true, Liveness: identity.LivenessBad, Problem: "canary returned 401"},
			disposition: model.DispositionBlocked,
			cause:       model.CauseAuthenticationFailed,
			mentions:    "not trustworthy",
		},
		{
			name:        "identity confirmed live",
			status:      identity.Status{ID: "admin", Usable: true, Monitored: true, Liveness: identity.LivenessGood, LastGood: past},
			disposition: model.DispositionExecuted,
			mentions:    "confirmed this identity authenticates",
		},
		{
			name:        "no canary configured",
			status:      identity.Status{ID: "admin", Usable: true, Monitored: false, Liveness: identity.LivenessUnknown},
			disposition: model.DispositionUntested,
			cause:       model.CauseNoOracle,
			mentions:    "expiry during the run could not be detected",
		},
		{
			name:        "canary configured but never completed",
			status:      identity.Status{ID: "admin", Usable: true, Monitored: true, Liveness: identity.LivenessUnknown},
			disposition: model.DispositionBlocked,
			cause:       model.CauseAuthenticationFailed,
			mentions:    "not known whether this identity can authenticate",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rows := identityCoverage([]identity.Status{tc.status})
			if len(rows) != 1 {
				t.Fatalf("rows = %d, want 1", len(rows))
			}
			r := rows[0]
			if r.Dimension != DimensionIdentity {
				t.Errorf("dimension = %q, want %q", r.Dimension, DimensionIdentity)
			}
			if r.Disposition != tc.disposition {
				t.Errorf("disposition = %s, want %s", r.Disposition, tc.disposition)
			}
			if r.Cause != tc.cause {
				t.Errorf("cause = %q, want %q", r.Cause, tc.cause)
			}
			if !strings.Contains(r.Detail, tc.mentions) {
				t.Errorf("detail %q does not mention %q", r.Detail, tc.mentions)
			}
		})
	}
}

// Temporal validity: a control issued inside the uncertainty window was
// produced by a credential that may already have expired.
func TestInvalidateExpiredControls(t *testing.T) {
	lastGood := time.Unix(1000, 0)
	firstBad := time.Unix(2000, 0)
	bad := identity.Status{
		ID: "admin", Usable: true, Monitored: true,
		Liveness: identity.LivenessBad, LastGood: lastGood, FirstBad: firstBad,
	}

	newResult := func() *Result {
		return &Result{
			Coverage: []model.CoverageEntry{
				{Dimension: DimensionOperation, Subject: "GET /a", CheckID: "c",
					Disposition: model.DispositionExecuted, Detail: "ran"},
				{Dimension: DimensionOperation, Subject: "GET /b", CheckID: "c",
					Disposition: model.DispositionExecuted, Detail: "ran"},
			},
			Findings: []model.Finding{
				{OperationID: "GET /a", CheckID: "c", State: model.StateConfirmed, Confidence: model.ConfidenceHigh},
				{OperationID: "GET /b", CheckID: "c", State: model.StateConfirmed, Confidence: model.ConfidenceHigh},
			},
		}
	}

	t.Run("control inside the window is withdrawn", func(t *testing.T) {
		res := newResult()
		invalidateExpiredControls(res, []controlUse{
			{subject: "GET /a", checkID: "c", identityID: "admin", at: time.Unix(1500, 0)},
		}, []identity.Status{bad})

		if res.Coverage[0].Disposition != model.DispositionBlocked {
			t.Errorf("row = %s, want blocked", res.Coverage[0].Disposition)
		}
		if res.Coverage[0].Cause != model.CauseAuthenticationFailed {
			t.Errorf("cause = %s, want authentication_failed", res.Coverage[0].Cause)
		}
		if res.Findings[0].State != model.StateSuspected {
			t.Errorf("finding = %s, want suspected", res.Findings[0].State)
		}
		if res.Findings[0].Confidence != model.ConfidenceMedium {
			t.Errorf("confidence = %s, want medium", res.Findings[0].Confidence)
		}
		if len(res.Findings[0].Verification.Unavailable) == 0 {
			t.Error("the withdrawal was not explained")
		}
		// The finding survives: the anonymous observation behind it never
		// involved the credential, so deleting it would hide a real bypass.
		if len(res.Findings) != 2 {
			t.Errorf("findings = %d, want 2; a withdrawal must not delete a finding", len(res.Findings))
		}

		// The untouched row is unaffected.
		if res.Coverage[1].Disposition != model.DispositionExecuted {
			t.Error("a row that used no control was withdrawn")
		}
		if res.Findings[1].State != model.StateConfirmed {
			t.Error("a finding that used no control was demoted")
		}
	})

	t.Run("control before the last good canary is trusted", func(t *testing.T) {
		res := newResult()
		invalidateExpiredControls(res, []controlUse{
			{subject: "GET /a", checkID: "c", identityID: "admin", at: time.Unix(500, 0)},
		}, []identity.Status{bad})

		if res.Coverage[0].Disposition != model.DispositionBlocked &&
			res.Findings[0].State != model.StateConfirmed {
			t.Error("a control confirmed good by a later canary was withdrawn anyway")
		}
		if res.Findings[0].State != model.StateConfirmed {
			t.Errorf("finding = %s, want confirmed; the canary vouched for the credential after "+
				"this control ran", res.Findings[0].State)
		}
	})

	t.Run("a live identity withdraws nothing", func(t *testing.T) {
		res := newResult()
		good := identity.Status{ID: "admin", Usable: true, Monitored: true,
			Liveness: identity.LivenessGood, LastGood: lastGood}
		invalidateExpiredControls(res, []controlUse{
			{subject: "GET /a", checkID: "c", identityID: "admin", at: time.Unix(1500, 0)},
		}, []identity.Status{good})

		if res.Findings[0].State != model.StateConfirmed {
			t.Error("a live identity's corroboration was withdrawn")
		}
	})

	t.Run("an identity that was never good withdraws everything it touched", func(t *testing.T) {
		res := newResult()
		neverGood := identity.Status{ID: "admin", Usable: true, Monitored: true,
			Liveness: identity.LivenessBad, FirstBad: firstBad}
		invalidateExpiredControls(res, []controlUse{
			{subject: "GET /a", checkID: "c", identityID: "admin", at: time.Unix(500, 0)},
		}, []identity.Status{neverGood})

		if res.Findings[0].State != model.StateSuspected {
			t.Errorf("finding = %s, want suspected", res.Findings[0].State)
		}
		if !strings.Contains(strings.Join(res.Findings[0].Verification.Unavailable, " "), "never confirmed good") {
			t.Errorf("the absence of any good observation is not stated: %v",
				res.Findings[0].Verification.Unavailable)
		}
	})
}

// Nothing about identities may change behaviour when none is configured.
func TestRunWithoutIdentitiesAddsNoRows(t *testing.T) {
	c := &stubCheck{id: "stub", applies: true, result: check.Result{
		Disposition: model.DispositionExecuted, Detail: "ok",
	}}
	res, err := Run(context.Background(), baseOptions([]model.Operation{op("GET", "/a")}, []Check{c}))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, e := range res.Coverage {
		if e.Dimension != DimensionOperation {
			t.Errorf("unexpected ledger dimension %q with no identity configured", e.Dimension)
		}
	}
	if res.Identities != nil {
		t.Errorf("identities reported with none configured: %+v", res.Identities)
	}
}

// probeIdentities must tolerate a nil set, which is the ordinary no-identity
// path, and must not panic on a cancelled context.
func TestProbeIdentitiesHandlesNilAndCancellation(t *testing.T) {
	probeIdentities(context.Background(), nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	probeIdentities(ctx, nil)
}

// A cross-role row records "the role boundary held" when the lower role's
// request is refused. If that identity's session had already expired, the
// refusal was an authentication failure, and the row must not stand as an
// enforced boundary.
func TestAnExpiredSessionDoesNotReadAsARoleBoundaryThatHeld(t *testing.T) {
	bad := identity.Status{
		ID: "user", Usable: true, Monitored: true,
		Liveness: identity.LivenessBad, LastGood: time.Unix(1000, 0), FirstBad: time.Unix(2000, 0),
	}
	res := &Result{Coverage: []model.CoverageEntry{
		{Dimension: DimensionRole, Subject: "GET /admin", CheckID: "cross-role", IdentityID: "user",
			Disposition: model.DispositionExecuted, Detail: "the role boundary held"},
	}}
	invalidateExpiredControls(res, []controlUse{
		{subject: "GET /admin", checkID: "cross-role", identityID: "user", at: time.Unix(1500, 0)},
	}, []identity.Status{bad})

	if e := res.Coverage[0]; e.Disposition != model.DispositionBlocked || e.Cause != model.CauseAuthenticationFailed {
		t.Fatalf("role row = %s/%s, want blocked/authentication_failed", e.Disposition, e.Cause)
	}

	// A route addressed through a fixture keys its control by the fixture, and
	// so must its finding: a confirmed cross-role read corroborated by an
	// expired session is demoted.
	res = &Result{Findings: []model.Finding{{OperationID: "GET /admin/{id}", CheckID: "cross-role",
		ResourceID: "fx", State: model.StateConfirmed, Confidence: model.ConfidenceHigh}}}
	invalidateExpiredControls(res, []controlUse{
		{subject: "GET /admin/{id}", checkID: "cross-role", identityID: "user", at: time.Unix(1500, 0), resourceID: "fx"},
	}, []identity.Status{bad})
	if res.Findings[0].State != model.StateSuspected {
		t.Errorf("finding = %s, want suspected", res.Findings[0].State)
	}
}

// A login identity that signed in again has a closed window. Results whose
// authenticated control ran inside it are withdrawn, because the session may
// already have been dead; results after it was confirmed good again stand.
func TestInvalidationAfterRecoveryCoversOnlyTheDeadInterval(t *testing.T) {
	recovered := identity.Status{
		ID: "alice", Usable: true, Monitored: true, Liveness: identity.LivenessGood,
		LastGood: time.Unix(3000, 0),
		Windows: []identity.Window{{
			From: time.Unix(1000, 0), FirstBad: time.Unix(2000, 0), To: time.Unix(3000, 0),
		}},
	}
	res := &Result{
		Coverage: []model.CoverageEntry{
			{Dimension: DimensionOperation, Subject: "GET /during", CheckID: "c",
				Disposition: model.DispositionExecuted, Detail: "ran"},
			{Dimension: DimensionOperation, Subject: "GET /after", CheckID: "c",
				Disposition: model.DispositionExecuted, Detail: "ran"},
			{Dimension: DimensionOperation, Subject: "GET /before", CheckID: "c",
				Disposition: model.DispositionExecuted, Detail: "ran"},
		},
		Findings: []model.Finding{
			{OperationID: "GET /during", CheckID: "c", State: model.StateConfirmed, Confidence: model.ConfidenceHigh},
			{OperationID: "GET /after", CheckID: "c", State: model.StateConfirmed, Confidence: model.ConfidenceHigh},
		},
	}
	invalidateExpiredControls(res, []controlUse{
		{subject: "GET /during", checkID: "c", identityID: "alice", at: time.Unix(2500, 0)},
		{subject: "GET /after", checkID: "c", identityID: "alice", at: time.Unix(3500, 0)},
		{subject: "GET /before", checkID: "c", identityID: "alice", at: time.Unix(900, 0)},
	}, []identity.Status{recovered})

	rows := map[string]model.CoverageEntry{}
	for _, e := range res.Coverage {
		rows[e.Subject] = e
	}
	if r := rows["GET /during"]; r.Disposition != model.DispositionBlocked || r.Cause != model.CauseAuthenticationFailed {
		t.Errorf("a result from inside the dead interval stands: %s/%s", r.Disposition, r.Cause)
	}
	if !strings.Contains(rows["GET /during"].Detail, "signed in again") {
		t.Errorf("the withdrawal does not say the identity recovered: %q", rows["GET /during"].Detail)
	}
	for _, s := range []string{"GET /after", "GET /before"} {
		if rows[s].Disposition != model.DispositionExecuted {
			t.Errorf("%s was withdrawn although it ran outside the dead interval", s)
		}
	}
	if res.Findings[0].State != model.StateSuspected || res.Findings[1].State != model.StateConfirmed {
		t.Errorf("findings = %s, %s; want suspected, confirmed", res.Findings[0].State, res.Findings[1].State)
	}
}
