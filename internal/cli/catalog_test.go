package cli

import (
	"testing"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/check"
	"github.com/jaylordibe/sulayi/internal/outcome"
)

// T1: every check an assessment registers is in the weakness-class catalogue,
// read from the very list the attack command builds, so a check registered
// without a catalogue entry fails here.
func TestEveryRegisteredCheckIsCatalogued(t *testing.T) {
	listed := map[string]bool{}
	for _, c := range catalog.Classes {
		for _, id := range c.Checks {
			listed[id] = true
		}
	}
	var ids []string
	for _, c := range nativeChecks(nil, outcome.Signals{}, nil, nil, nil) {
		ids = append(ids, c.Metadata().ID)
	}
	owner, role := resourceChecks(outcome.Signals{}, nil)
	co, cr := owner.(check.CrossOwner), role.(check.CrossRole)
	ids = append(ids, co.Metadata().ID, co.WriteMetadata().ID, cr.Metadata().ID)
	for _, id := range ids {
		if !listed[id] {
			t.Errorf("check %s is registered but in no catalogue class", id)
		}
	}
}
