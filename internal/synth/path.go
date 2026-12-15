package synth

import (
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/resource"
)

// PathValues fills an operation's path parameters, for a check that needs an
// addressable request but asserts nothing about who owns what it addresses.
//
// A fixture is the first authority: the first, in sorted order, that applies
// to the operation and binds it, so two runs address the same resource. Then,
// for an operation a front end was seen calling, the values it was seen
// calling it with (ADR-0029): before observed ids were templated, that
// concrete path was the operation, and it stays addressable. A
// specification's example is never used: it names a record that may not
// exist, or someone else's. Only the observer sets an observed value, so a
// specification's parameter that an observation merged into carries none. Ownership checks do not use this: an observed
// value has no known owner.
func PathValues(op model.Operation, fixtures []resource.Fixture) (map[string]string, bool) {
	required := op.RequiredPathParams()
	if len(required) == 0 {
		return nil, true
	}
	sorted := make([]resource.Fixture, len(fixtures))
	copy(sorted, fixtures)
	resource.SortFixtures(sorted)
	for _, f := range sorted {
		if !f.AppliesTo(op) {
			continue
		}
		if _, err := resource.Bind(op, f.Values); err == nil {
			return f.Values, true
		}
	}
	values := map[string]string{}
	for _, p := range op.Parameters {
		if p.In == "path" && p.Observed != "" {
			values[p.Name] = p.Observed
		}
	}
	if _, err := resource.Bind(op, values); err != nil {
		return nil, false
	}
	return values, true
}
