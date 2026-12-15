package check

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/outcome"
	"github.com/jaylordibe/sulayi/internal/resource"
)

// A write is confirmed by observing the owner's view of the resource change,
// never by the status the write returned.
//
// This is not pedantry. An application with no authorization on its update path
// frequently still returns 200 for a write it silently discarded — because the
// record was filtered out of the query the update ran against, because a
// validation layer dropped unknown fields, or because the handler returns its
// input rather than the stored row. Confirming on the status alone reports those
// as unauthorized writes, and every one of them is wrong.
//
// So the sequence is: read as the owner, write as the non-owner, read as the
// owner again, and compare the two owner-side reads. Only a change visible to
// the owner proves the write landed.

// CleanupTimeout bounds everything after a cross-owner write may have reached
// the target: reading the owner's view, restoring the fixture and verifying the
// restoration. It runs even after the assessment is cancelled, so it must be
// short.
const CleanupTimeout = 30 * time.Second

// runMutation performs the read-write-read sequence.
func (c CrossOwner) runMutation(ctx context.Context, p ResourcePlan) Result {
	var exchanges []model.Exchange
	uses := []ControlUse{}

	block := func(cause model.BlockedCause, detail string) Result {
		return Result{
			Disposition: model.DispositionBlocked, Cause: cause, Detail: detail,
			Exchanges: exchanges, ControlsUsed: uses,
		}
	}

	if cause, why := identitiesUsable(p); cause != model.CauseNone {
		return block(cause, why)
	}
	if p.ReadURL == "" {
		return block(model.CauseNoOracle, fmt.Sprintf(
			"no readable operation addresses fixture %q, so an unauthorized write could not be "+
				"verified by observing the owner's view of the resource. A write is never confirmed "+
				"from its own response status", p.Fixture.ID))
	}
	if p.Fixture.Mutation == nil {
		return block(model.CauseNoOracle, "no mutation values are configured for this fixture")
	}
	body, err := mutationBody(p.Fixture.Mutation.Values)
	if err != nil {
		return block(model.CauseNoOracle, "the configured mutation values could not be encoded: "+err.Error())
	}

	// Step 1: the owner's view before the write.
	beforeEx, err := p.Owner.Do(ctx, p.ReadOperation.Method, p.ReadURL, probeHeaders())
	if beforeEx.Request.URL != "" {
		exchanges = append(exchanges, beforeEx)
	}
	uses = append(uses, ControlUse{IdentityID: p.Owner.ID(), At: c.now()})
	if err != nil || beforeEx.Response == nil {
		return block(transportCause(err), "the owner's before-state could not be read, so a change "+
			"could not have been detected: "+summarize(err))
	}
	if cls := outcome.Classify(beforeEx.Response, c.Signals); cls.Outcome != model.OutcomeAllowed {
		return block(model.CauseMissingResource, fmt.Sprintf(
			"the owner %s could not read fixture %q before the write (%s), so it is not a valid "+
				"ownership fixture and no change could be attributed", p.Owner.ID(), p.Fixture.ID, cls.Reason))
	}

	// Step 2: the unauthorized write.
	// A PUT replaces the whole resource: if the non-owner's lands, every field
	// it did not carry may be gone, and writing back only the fields it set
	// would not restore them (D12). So the owner's full representation is
	// read first, unredacted and in memory only, and a PUT whose resource
	// cannot be snapshotted is not sent.
	var snapshot map[string]any
	if strings.EqualFold(p.Operation.Method, "PUT") {
		doc, err := c.snapshot(ctx, p, &uses)
		if err != nil {
			cause := model.CauseNoOracle
			if httpx.NotSent(err) {
				cause = transportCause(err)
			}
			return block(cause, "the owner's full representation of the resource could not be read, so a "+
				"PUT that landed could not be undone and none was sent: "+summarize(err))
		}
		var ok bool
		if snapshot, ok = restorable(doc, p.Operation, p.Fixture.Mutation.Values); !ok {
			return block(model.CauseNoOracle, "a PUT replaces the whole resource, and no request schema "+
				"declares writable properties holding the mutated fields, so it is not known what a "+
				"restoration may write back; a write that could not be undone was not sent")
		}
	}

	attackerEx, writeErr := p.Attacker.DoWithBody(ctx, p.Operation.Method, p.URL, map[string][]string{
		"Accept":        {"application/json, */*"},
		"Content-Type":  {"application/json"},
		"Cache-Control": {"no-cache"},
	}, body)
	if attackerEx.Request.URL != "" {
		exchanges = append(exchanges, attackerEx)
	}
	uses = append(uses, ControlUse{IdentityID: p.Attacker.ID(), At: c.now()})
	if writeErr != nil && httpx.NotSent(writeErr) {
		// Refused, out of scope, over budget or cancelled before it left: the
		// target never saw it, so there is nothing to observe or put back.
		return block(transportCause(writeErr), "the cross-owner write was not sent: "+summarize(writeErr))
	}

	// From here the write may have reached the target, so everything that
	// observes or reverses it runs on its own context. Cancelling the
	// assessment, or reaching its deadline, must not be what stops a fixture
	// being put back: that would make stopping a run the way data gets left
	// modified. The phase is still bounded, in time here and in requests by the
	// client's cleanup allowance.
	post, cancel := context.WithTimeout(httpx.Cleanup(context.WithoutCancel(ctx)), CleanupTimeout)
	defer cancel()

	// A cleanup that cannot be completed or verified is reported as such, never
	// as a clean run.
	unknown := func(cause model.BlockedCause, detail string) Result {
		r := block(cause, detail)
		r.ToolFailure = fmt.Sprintf("fixture %q may have been modified by the cross-owner write check "+
			"and was not restored: %s", p.Fixture.ID, detail)
		return r
	}

	// Step 3: the owner's view after the write.
	afterEx, err := p.Owner.Do(post, p.ReadOperation.Method, p.ReadURL, probeHeaders())
	if afterEx.Request.URL != "" {
		exchanges = append(exchanges, afterEx)
	}
	uses = append(uses, ControlUse{IdentityID: p.Owner.ID(), At: c.now()})
	if err != nil || afterEx.Response == nil {
		return unknown(transportCause(err), "the owner's after-state could not be read, so it is not "+
			"known whether the write landed: "+summarize(err))
	}
	if cls := outcome.Classify(afterEx.Response, c.Signals); cls.Outcome != model.OutcomeAllowed {
		return unknown(model.CauseIndeterminateOutcome, fmt.Sprintf(
			"the owner could read fixture %q before the write and not after (%s). Something changed, "+
				"but it cannot be established that the non-owner's write caused it — the resource may "+
				"equally have been removed by the application or by another actor",
			p.Fixture.ID, cls.Reason))
	}
	applied := mutationApplied(beforeEx.Response, afterEx.Response, p.Fixture.Mutation.Values)

	// The write's own response may have been lost while the request still
	// reached the target. The owner's view decides whether it landed — a
	// status never confirms a write — but a write that did not complete and
	// changed nothing proves nothing about the boundary either way.
	if writeErr != nil || attackerEx.Response == nil {
		if !applied.Changed {
			return block(transportCause(writeErr), "the cross-owner write did not complete and the "+
				"owner's view is unchanged, so there was nothing to restore and nothing was "+
				"established about the boundary: "+summarize(writeErr))
		}
		attackerEx.Response = &model.CapturedResponse{}
	}
	writeCls := outcome.Classify(attackerEx.Response, c.Signals)

	if !applied.Changed {
		// The write did not land. If it nevertheless returned success, that is
		// worth saying plainly: it is exactly the response that would have been
		// reported as a vulnerability by a status-only check.
		detail := fmt.Sprintf("the cross-owner write by %s did not change fixture %q as its owner "+
			"sees it, so the authorization boundary held", p.Attacker.ID(), p.Fixture.ID)
		if writeCls.Outcome == model.OutcomeAllowed {
			detail += fmt.Sprintf(". The write reported success (%s) but the owner's view is "+
				"unchanged, so the success was not real — confirming on the status alone would "+
				"have been a false positive", writeCls.Reason)
		}
		return Result{
			Disposition: model.DispositionExecuted, Detail: detail,
			Exchanges: exchanges, ControlsUsed: uses,
		}
	}

	// The owner's view changed. Restore it if we can, and say what happened
	// either way.
	restore := c.restore(post, p, applied, snapshot, &exchanges, &uses)

	if p.Fixture.CrossOwnerAccess == resource.CrossOwnerAllowed {
		return Result{
			Disposition: model.DispositionExecuted,
			Detail: fmt.Sprintf("fixture %q is declared as legitimately shared, so the write by %s "+
				"is expected behaviour and is not a finding. %s",
				p.Fixture.ID, p.Attacker.ID(), restore.detail),
			Exchanges: exchanges, ControlsUsed: uses,
		}
	}

	finding := &model.Finding{
		CheckID:         CrossOwnerWriteID,
		Title:           "A resource is modifiable by an identity that does not own it",
		State:           model.StateConfirmed,
		Severity:        model.SeverityCritical,
		Confidence:      model.ConfidenceHigh,
		CWE:             []string{"CWE-639", "CWE-284"},
		OWASP:           []string{"API1:2023 Broken Object Level Authorization"},
		OperationID:     p.Operation.ID,
		IdentityID:      p.Attacker.ID(),
		ResourceID:      p.Fixture.ID,
		OwnerIdentityID: p.Fixture.Owner,
		Expected: fmt.Sprintf("fixture %q is owned by %s and is declared as not accessible to other "+
			"identities, so a write by %s should have been refused and should have changed nothing",
			p.Fixture.ID, p.Owner.ID(), p.Attacker.ID()),
		Actual: fmt.Sprintf("%s modified a resource owned by %s. %s",
			p.Attacker.ID(), p.Owner.ID(), applied.Detail),
		Verification: model.VerificationRecord{
			Strategy: "owner-read-then-cross-owner-write-then-owner-reread",
			Steps: []model.VerificationStep{
				{Name: "owner-control-established", Passed: true,
					Detail: "the owner " + p.Owner.ID() + " could read the resource before the write"},
				{Name: "non-owner-identity-live", Passed: true,
					Detail: "the non-owner " + p.Attacker.ID() + " authenticates successfully"},
				{Name: "owner-visible-state-changed", Passed: true, Detail: applied.Detail},
				{Name: "change-matches-written-values", Passed: true,
					Detail: "the owner now sees the values the non-owner wrote, so the change is " +
						"attributable to that request rather than to unrelated activity"},
			},
			Performed: true,
			Result: "an identity that does not own the resource changed it, and the change is " +
				"visible to the owner",
		},
		Remediation: "Scope the update path by the calling identity, not by the identifier alone. " +
			"Returning success for a write that was silently discarded is also worth correcting, " +
			"because it hides the failure from legitimate clients.",
		Reproduction: []string{
			fmt.Sprintf("%s %s as %s (the owner) — note the current state", p.ReadOperation.Method, p.ReadURL, p.Owner.ID()),
			fmt.Sprintf("%s %s as %s (not the owner) with the configured values", p.Operation.Method, p.URL, p.Attacker.ID()),
			fmt.Sprintf("%s %s as %s again — the state has changed", p.ReadOperation.Method, p.ReadURL, p.Owner.ID()),
		},
	}

	return Result{
		Disposition: model.DispositionExecuted,
		Detail: fmt.Sprintf("a non-owner (%s) changed fixture %q owned by %s, confirmed by the owner's "+
			"own view of the resource. %s", p.Attacker.ID(), p.Fixture.ID, p.Owner.ID(), restore.detail),
		Finding:      finding,
		Exchanges:    exchanges,
		ControlsUsed: uses,
		ToolFailure:  restore.toolFailure,
	}
}

// restoreOutcome is what happened when we tried to put the resource back.
type restoreOutcome struct {
	detail string
	// toolFailure is set when the resource was left modified. It is surfaced as
	// run-level tool state rather than buried in a detail string, because a
	// failed cleanup means somebody's data is still wrong.
	toolFailure string
}

// restore attempts to put the mutated fields back as the owner.
//
// This is explicitly best-effort and its outcome is always reported. Rollback is
// not promised: the application may reject the write, may have recomputed
// dependent fields, or may not accept the same shape on the way back. What is
// promised is that the report says which of those happened, because silently
// leaving a resource modified is the kind of side effect that makes a team stop
// running a security tool.
func (c CrossOwner) restore(
	ctx context.Context,
	p ResourcePlan,
	applied mutationResult,
	snapshot map[string]any,
	exchanges *[]model.Exchange,
	uses *[]ControlUse,
) restoreOutcome {
	if len(applied.Before) == 0 {
		return restoreOutcome{
			detail: "The original values of the changed fields were not present in the owner's " +
				"before-state, so no restoration was attempted and the resource is left modified.",
			toolFailure: fmt.Sprintf("fixture %q was modified by the cross-owner write check and could "+
				"not be restored: the original values were not observable", p.Fixture.ID),
		}
	}
	body, err := mutationBody(applied.Before)
	if snapshot != nil {
		body, err = mutationBody(snapshot)
	}
	if err != nil {
		return restoreOutcome{
			detail:      "The original values could not be encoded, so the resource is left modified.",
			toolFailure: fmt.Sprintf("fixture %q was modified and could not be restored: %v", p.Fixture.ID, err),
		}
	}

	ex, err := p.Owner.DoWithBody(ctx, p.Operation.Method, p.URL, map[string][]string{
		"Accept":       {"application/json, */*"},
		"Content-Type": {"application/json"},
	}, body)
	if ex.Request.URL != "" {
		*exchanges = append(*exchanges, ex)
	}
	*uses = append(*uses, ControlUse{IdentityID: p.Owner.ID(), At: c.now()})
	if err != nil || ex.Response == nil {
		return restoreOutcome{
			detail: "Restoration as the owner could not be completed, so the resource is left modified.",
			toolFailure: fmt.Sprintf("fixture %q was modified by the cross-owner write check and the "+
				"restoring request failed: %s", p.Fixture.ID, summarize(err)),
		}
	}

	// Confirm the restoration rather than assuming it.
	verifyEx, verr := p.Owner.Do(ctx, p.ReadOperation.Method, p.ReadURL, probeHeaders())
	if verifyEx.Request.URL != "" {
		*exchanges = append(*exchanges, verifyEx)
	}
	*uses = append(*uses, ControlUse{IdentityID: p.Owner.ID(), At: c.now()})
	if verr != nil || verifyEx.Response == nil {
		return restoreOutcome{
			detail: "Restoration was attempted but could not be verified, so the resource may still be modified.",
			toolFailure: fmt.Sprintf("fixture %q was modified and the restoration could not be "+
				"verified: %s", p.Fixture.ID, summarize(verr)),
		}
	}
	back := valuesPresent(verifyEx.Response, applied.Before)
	if back && snapshot != nil {
		// The changed fields are back; a PUT must also have brought back the
		// fields it would have dropped. Compared on an unredacted read, since
		// evidence masks the very values a comparison needs.
		now, nerr := c.snapshot(ctx, p, uses)
		if nerr == nil {
			now, back = unwrapRepresentation(now, snapshot)
			back = back && representationRestored(now, snapshot)
		} else {
			back = false
		}
	}
	if !back {
		return restoreOutcome{
			detail: "Restoration was attempted as the owner but the original values are not back, so " +
				"the resource is left modified.",
			toolFailure: fmt.Sprintf("fixture %q was modified by the cross-owner write check and the "+
				"restoration did not take effect", p.Fixture.ID),
		}
	}
	return restoreOutcome{
		detail: "The changed fields were restored to their original values as the owner, and the " +
			"restoration was verified by re-reading the resource.",
	}
}

// snapshot reads the owner's view of the resource whole and unredacted. It goes
// through the owner's Relay — read-only in every profile, never evidence — and
// is kept only for as long as the check runs.
func (c CrossOwner) snapshot(ctx context.Context, p ResourcePlan, uses *[]ControlUse) (map[string]any, error) {
	resp, err := p.Owner.Relay(ctx, p.ReadOperation.Method, p.ReadURL, probeHeaders())
	*uses = append(*uses, ControlUse{IdentityID: p.Owner.ID(), At: c.now()})
	if err != nil {
		return nil, err
	}
	if outcome.Classify(&model.CapturedResponse{Status: resp.Status}, c.Signals).Outcome != model.OutcomeAllowed {
		return nil, fmt.Errorf("the owner's read answered %d", resp.Status)
	}
	doc, ok := decodeObject(&model.CapturedResponse{Body: resp.Body})
	if !ok {
		return nil, fmt.Errorf("the owner's view of the resource is not a JSON object")
	}
	return doc, nil
}

// unwrapRepresentation returns the object that holds the changed fields: the
// document itself, or the envelope findField found them in ({"data": {...}}
// beside a "meta", say), since a PUT takes the resource and not its envelope.
// It returns false when the changed fields are not all in one object, which a
// write-back could not then be built from.
func unwrapRepresentation(doc map[string]any, changed map[string]any) (map[string]any, bool) {
	holds := func(m map[string]any) bool {
		for k := range changed {
			if _, ok := m[k]; !ok {
				return false
			}
		}
		return true
	}
	if holds(doc) {
		return doc, true
	}
	for _, w := range []string{"data", "result", "item", "record", "attributes", "payload"} {
		if inner, ok := doc[w].(map[string]any); ok && holds(inner) {
			return inner, true
		}
	}
	return nil, false
}

// representationRestored reports whether every field a restoration wrote back
// holds its prior value again.
func representationRestored(now, wrote map[string]any) bool {
	for k, v := range wrote {
		got, ok := now[k]
		if !ok || canonical(got) != canonical(v) {
			return false
		}
	}
	return true
}

// restorable is what a restoring PUT would send: the resource inside the
// owner's read, cut to the writable properties the operation's request schema
// declares. It is false when there is no such schema, or when the result does
// not carry every field the mutation sets, since a body that would not put
// those back — or would send nothing — replaces the resource with something it
// never was.
func restorable(doc map[string]any, op model.Operation, mutation map[string]any) (map[string]any, bool) {
	res, ok := unwrapRepresentation(doc, mutation)
	if !ok {
		return nil, false
	}
	res = writable(res, op)
	if res == nil {
		return nil, false
	}
	for k := range mutation {
		if _, has := res[k]; !has {
			return nil, false
		}
	}
	return res, true
}

// writable keeps the properties the operation's request schema declares as
// writable, so fields the server manages (an id, a timestamp) are not sent
// back to an API that rejects them, and a comparison of what came back is not
// thrown by a field the server rewrites. It is nil when no JSON request schema
// declares properties.
func writable(snapshot map[string]any, op model.Operation) map[string]any {
	var props map[string]*model.Schema
	if op.Body != nil {
		media := make([]string, 0, len(op.Body.Content))
		for m := range op.Body.Content {
			media = append(media, m)
		}
		sort.Strings(media)
		for _, m := range media {
			if sc := op.Body.Content[m]; sc != nil && strings.Contains(m, "json") && len(sc.Properties) > 0 {
				props = sc.Properties
				break
			}
		}
	}
	if props == nil {
		return nil
	}
	out := make(map[string]any, len(props))
	for k, v := range snapshot {
		if sc, ok := props[k]; ok && (sc == nil || !sc.ReadOnly) {
			out[k] = v
		}
	}
	return out
}
