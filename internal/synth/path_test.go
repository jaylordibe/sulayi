package synth

import (
	"testing"

	"github.com/jaylordibe/sulayi/internal/model"
)

// A specification's example is never a path value, even once a recording has
// corroborated the operation it documents; a recorded value is.
func TestPathValuesTakeOnlyObservedValues(t *testing.T) {
	spec := model.Operation{ID: "GET /api/orders/{orderId}", Method: "GET", PathTemplate: "/api/orders/{orderId}",
		BaseURL: "http://app.test",
		Parameters: []model.Parameter{{Name: "orderId", In: "path", Required: true,
			Schema: &model.Schema{Type: "string", Example: "SPEC-EXAMPLE"}}},
		Sources: []model.Source{{Kind: model.SourceOpenAPIFile}, {Kind: model.SourceHAR}}}
	if v, ok := PathValues(spec, nil); ok {
		t.Errorf("a specification's example was used: %v", v)
	}
	if got := model.RecipeOperationOf(spec).Parameters[0]; got.Observed != "" || got.Schema != nil {
		t.Errorf("the recipe kept a specification's example: %+v", got)
	}
	seen := spec
	seen.Parameters = []model.Parameter{{Name: "orderId", In: "path", Required: true, Observed: "17"}}
	if v, ok := PathValues(seen, nil); !ok || v["orderId"] != "17" {
		t.Errorf("an observed value was not used: %v %v", v, ok)
	}
}
