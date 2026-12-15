package synth

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/model"
)

func ptr[T any](v T) *T { return &v }

func order() *model.Schema {
	return &model.Schema{Type: "object", Required: []string{"customer", "status", "quantity", "address", "tags", "id"},
		Properties: map[string]*model.Schema{
			"id":       {Type: "string", ReadOnly: true},
			"customer": {Type: "string", Format: "email", Example: "jane@shop.test"},
			"status":   {Type: "string", Enum: []any{"pending", "paid"}},
			"quantity": {Type: "integer", Minimum: ptr(5.0)},
			"note":     {Type: "string"},
			"tags":     {Type: "array", Items: &model.Schema{Type: "string", MaxLength: ptr(8)}},
			"address": {Type: "object", Required: []string{"city"}, Properties: map[string]*model.Schema{
				"city": {Type: "string", Example: "Lisbon"}}},
		}}
}

func TestBodyFillsRequiredPropertiesOnly(t *testing.T) {
	body, filled, err := Body(order(), map[string]any{"status": "paid"}, "m1")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	got := string(raw)
	for _, want := range []string{`"status":"paid"`, `"quantity":5`, `"address":{"city":"Lisbon"}`,
		`"customer":"sulayi-m1@example.com"`, `"tags":["sulayi-m"]`} {
		if !strings.Contains(got, want) {
			t.Errorf("body %s lacks %s", got, want)
		}
	}
	if strings.Contains(got, `"note"`) || strings.Contains(got, `"id"`) {
		t.Errorf("an optional or read-only property was sent: %s", got)
	}
	if strings.Join(filled, ",") != "address.city,address,customer,quantity,tags" {
		t.Errorf("filled = %v", filled)
	}
}

func TestBodyRefusesWhatItCannotFill(t *testing.T) {
	s := &model.Schema{Type: "object", Required: []string{"sku", "blob", "ghost"}, Properties: map[string]*model.Schema{
		"sku":  {Type: "string", Pattern: `^[A-Z]{3}-\d{4}$`},
		"blob": {Type: "object", Truncated: true},
	}}
	_, _, err := Body(s, nil, "m")
	var u *Unfillable
	if !errors.As(err, &u) || strings.Join(u.Fields, ",") != "blob,ghost,sku" {
		t.Fatalf("err = %v", err)
	}
	// An operator value is taken as given.
	if _, _, err := Body(s, map[string]any{"sku": "ABC-1234", "blob": map[string]any{}, "ghost": 1}, "m"); err != nil {
		t.Errorf("given values were not honoured: %v", err)
	}
}

func TestBodyRefusesANonObject(t *testing.T) {
	if _, _, err := Body(&model.Schema{Type: "array"}, nil, "m"); err == nil {
		t.Error("an array body was accepted")
	}
}

// A string whose pattern asks for a number is filled with a neutral one.
func TestBodyFillsANumericPattern(t *testing.T) {
	s := &model.Schema{Type: "object", Required: []string{"price"}, Properties: map[string]*model.Schema{
		"price": {Type: "string", Format: "decimal", Pattern: `^\d{0,18}(\.\d{0,2})?$`}}}
	body, _, err := Body(s, nil, "m")
	if err != nil || body["price"] != "1" {
		t.Errorf("body = %v, err = %v", body, err)
	}
}

// Nothing a specification documents may decide whose a record is, reach a
// third party, or have the wrong type.
func TestBodyNeverTakesAuthorityOrReachableValuesFromTheSpecification(t *testing.T) {
	s := &model.Schema{Type: "object", Required: []string{"ownerId", "role", "notify", "hook", "count", "kind"},
		Properties: map[string]*model.Schema{
			"ownerId": {Type: "string", Example: "123"},
			"role":    {Type: "string", Enum: []any{"admin", "user"}},
			"notify":  {Type: "string", Example: "jane@realco.example"},
			"hook":    {Type: "string", Example: "https://hooks.realco.example/T0"},
			"count":   {Type: "integer", Example: "abc", Minimum: ptr(0.5)},
			"kind":    {Type: "string", Enum: []any{nil}},
		}}
	_, _, err := Body(s, nil, "m")
	var u *Unfillable
	if !errors.As(err, &u) || strings.Join(u.Fields, ",") != "kind,ownerId,role" {
		t.Fatalf("err = %v, want kind, ownerId and role refused", err)
	}
	body, _, err := Body(s, map[string]any{"ownerId": "me", "role": "user", "kind": "a"}, "m")
	if err != nil {
		t.Fatal(err)
	}
	if body["notify"] == "jane@realco.example" || body["hook"] == "https://hooks.realco.example/T0" {
		t.Errorf("a reachable example was sent: %v", body)
	}
	if body["count"] != int64(1) {
		t.Errorf("count = %v, want 1: a string example on an integer, and the minimum rounded up", body["count"])
	}
}

// A schema that asks for an absurd length, or requires nothing, sends nothing.
func TestBodyRefusesWhatCannotBeSentSensibly(t *testing.T) {
	huge := &model.Schema{Type: "object", Required: []string{"a"}, Properties: map[string]*model.Schema{
		"a": {Type: "string", MinLength: ptr(2000000000)}}}
	if _, _, err := Body(huge, nil, "m"); err == nil {
		t.Error("a two-gigabyte string was synthesized")
	}
	if _, _, err := Body(&model.Schema{Type: "object"}, nil, "m"); err == nil {
		t.Error("an empty body was proposed")
	}
	// Nothing marked required: the writable properties are filled.
	body, _, err := Body(&model.Schema{Type: "object", Properties: map[string]*model.Schema{
		"title": {Type: "string"}, "id": {Type: "integer", ReadOnly: true},
		"userId": {Type: "string", Example: "123"}}}, nil, "m")
	if err != nil || body["title"] != "sulayi-m" || body["id"] != nil || body["userId"] != nil {
		t.Errorf("body = %v, err = %v", body, err)
	}
	// A fan-out of shared nodes is refused, not expanded.
	leaf := &model.Schema{Type: "string"}
	node := leaf
	for d := 0; d < 7; d++ {
		props := map[string]*model.Schema{}
		var req []string
		for i := 0; i < 6; i++ {
			k := string(rune('a' + i))
			props[k], req = node, append(req, k)
		}
		node = &model.Schema{Type: "object", Required: req, Properties: props}
	}
	if _, _, err := Body(node, nil, "m"); err == nil {
		t.Error("a 6^7 fan-out was synthesized")
	}
}
