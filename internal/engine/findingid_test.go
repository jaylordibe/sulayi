package engine

import (
	"testing"

	"github.com/jaylordibe/sulayi/internal/model"
)

// D7: a finding's id distinguishes who made the request and which input it is
// about, so two findings on one operation never share an id.
func TestFindingIDDistinguishesIdentityAndInput(t *testing.T) {
	anon := model.AnonymousIdentity().ID
	ids := map[string]bool{}
	for _, f := range []model.Finding{
		{IdentityID: anon},
		{IdentityID: anon, Parameter: "query parameter q"},
		{IdentityID: anon, Parameter: "query parameter sort"},
		{IdentityID: "alice", Parameter: "query parameter q"},
		{IdentityID: "bob"},
	} {
		id := findingID("reflected-xss", "GET /search", f)
		if ids[id] {
			t.Errorf("duplicate id %q for %+v", id, f)
		}
		ids[id] = true
	}
	// A finding with neither keeps the id it always had, so existing
	// references to it stay valid.
	if got := findingID("declared-auth-not-enforced", "GET /a", model.Finding{IdentityID: anon}); got != "declared-auth-not-enforced:GET /a" {
		t.Errorf("plain id = %q", got)
	}
}
