package openapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
)

func TestRequestBodySchemasAreKept(t *testing.T) {
	res := parse(t, `{"openapi":"3.0.3","info":{"title":"t","version":"1"},
	  "components":{
	    "schemas":{
	      "Base":{"type":"object","required":["id"],"properties":{
	        "id":{"type":"integer","format":"int64","readOnly":true},
	        "createdAt":{"type":"string","format":"date-time","readOnly":true}}},
	      "User":{"allOf":[{"$ref":"#/components/schemas/Base"},
	        {"type":"object","required":["email"],"properties":{
	          "email":{"type":"string","format":"email","maxLength":120},
	          "role":{"type":"string","enum":["user","admin"],"default":"user"},
	          "password":{"type":"string","writeOnly":true,"minLength":8},
	          "tags":{"type":"array","items":{"type":"string"}},
	          "nick":{"type":"string","nullable":true}}}]}},
	    "requestBodies":{"UserBody":{"required":true,"content":{
	      "application/json":{"schema":{"$ref":"#/components/schemas/User"}},
	      "Application/X-WWW-Form-Urlencoded":{"schema":{"$ref":"#/components/schemas/User"}}}}}},
	  "paths":{"/users":{"post":{"requestBody":{"$ref":"#/components/requestBodies/UserBody"}}}}}`)
	op := opByID(t, res, "POST /users")
	if op.Body == nil || !op.Body.Required {
		t.Fatalf("body = %+v, want a required body", op.Body)
	}
	if _, ok := op.Body.Content["application/x-www-form-urlencoded"]; !ok {
		t.Errorf("media types are not lower-cased: %v", op.Body.Content)
	}
	s := op.Body.Content["application/json"]
	if s == nil || s.Type != "object" {
		t.Fatalf("schema = %+v, want an object", s)
	}
	if got := strings.Join(s.Required, ","); got != "id,email" {
		t.Errorf("allOf required = %q, want id,email (branch order)", got)
	}
	checks := map[string]func(*model.Schema) bool{
		"id":        func(p *model.Schema) bool { return p.ReadOnly && p.Type == "integer" && p.Format == "int64" },
		"createdAt": func(p *model.Schema) bool { return p.ReadOnly },
		"email":     func(p *model.Schema) bool { return p.Format == "email" && p.MaxLength != nil && *p.MaxLength == 120 },
		"role":      func(p *model.Schema) bool { return len(p.Enum) == 2 && p.Default == "user" },
		"password":  func(p *model.Schema) bool { return p.WriteOnly && p.MinLength != nil && *p.MinLength == 8 },
		"tags":      func(p *model.Schema) bool { return p.Type == "array" && p.Items != nil && p.Items.Type == "string" },
		"nick":      func(p *model.Schema) bool { return p.Nullable },
	}
	for name, ok := range checks {
		p := s.Properties[name]
		if p == nil || !ok(p) {
			t.Errorf("property %s = %+v", name, p)
		}
	}
}

func TestParameterSchemasAndOpenAPI31Types(t *testing.T) {
	res := parse(t, `{"openapi":"3.1.0","info":{"title":"t","version":"1"},
	  "paths":{"/items/{id}":{"get":{"parameters":[
	    {"name":"id","in":"path","required":true,"schema":{"type":"string","format":"uuid"}},
	    {"name":"limit","in":"query","schema":{"type":["integer","null"],"minimum":1,"maximum":100,"examples":[10]}}]}}}}`)
	op := opByID(t, res, "GET /items/{id}")
	byName := map[string]model.Parameter{}
	for _, p := range op.Parameters {
		byName[p.Name] = p
	}
	if s := byName["id"].Schema; s == nil || s.Format != "uuid" {
		t.Errorf("id schema = %+v", s)
	}
	s := byName["limit"].Schema
	if s == nil || s.Type != "integer" || !s.Nullable || *s.Minimum != 1 || *s.Maximum != 100 {
		t.Fatalf("limit schema = %+v", s)
	}
	if n, ok := s.Example.(json.Number); !ok || n.String() != "10" {
		t.Errorf("3.1 examples[0] = %#v, want 10", s.Example)
	}
}

// A self-referencing schema ends in a truncated node; it never recurses.
func TestReferenceCyclesAreCut(t *testing.T) {
	res := parse(t, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "components":{"schemas":{
	    "Node":{"type":"object","properties":{"child":{"$ref":"#/components/schemas/Node"},
	      "peer":{"$ref":"#/components/schemas/Peer"}}},
	    "Peer":{"type":"object","properties":{"back":{"$ref":"#/components/schemas/Node"}}},
	    "Loop":{"$ref":"#/components/schemas/Loop"}}},
	  "paths":{"/n":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Node"}}}}}},
	           "/l":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Loop"}}}}}}}}`)
	n := opByID(t, res, "POST /n").Body.Content["application/json"]
	if !n.Properties["child"].Truncated {
		t.Errorf("direct cycle not cut: %+v", n.Properties["child"])
	}
	if !n.Properties["peer"].Properties["back"].Truncated {
		t.Errorf("indirect cycle not cut")
	}
	if l := opByID(t, res, "POST /l").Body.Content["application/json"]; l != nil && !l.Truncated {
		t.Errorf("a reference to itself = %+v, want nothing or a truncated node", l)
	}
}

// A schema referenced from an external location is refused and recorded, as a
// parameter reference always was.
func TestExternalSchemaRefsAreRefused(t *testing.T) {
	res := parse(t, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
	    "x":{"$ref":"http://169.254.169.254/latest/meta-data/"},
	    "y":{"$ref":"file:///etc/passwd"}}}}}}}}}}`)
	if len(res.ExternalRefs) != 2 {
		t.Fatalf("external refs = %v, want 2", res.ExternalRefs)
	}
	if props := opByID(t, res, "POST /a").Body.Content["application/json"].Properties; len(props) != 0 {
		t.Errorf("external refs were resolved: %+v", props)
	}
}

// A schema graph built to fan out exponentially is memoised and bounded: it
// converts quickly and every operation still parses.
func TestSchemaFanOutIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"openapi":"3.0.0","info":{"title":"t","version":"1"},"components":{"schemas":{`)
	const levels = 40
	for i := 0; i < levels; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		next := fmt.Sprintf(`{"$ref":"#/components/schemas/S%d"}`, i+1)
		if i == levels-1 {
			next = `{"type":"string"}`
		}
		fmt.Fprintf(&b, `"S%d":{"type":"object","properties":{"a":%s,"b":%s},"allOf":[%s,%s]}`, i, next, next, next, next)
	}
	b.WriteString(`}},"paths":{`)
	for i := 0; i < 500; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"/p%d":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/S0"}}}}}}`, i)
	}
	b.WriteString(`}}`)

	start := time.Now()
	res := parse(t, b.String())
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("parse took %s", elapsed)
	}
	if len(res.Operations) != 500 {
		t.Fatalf("operations = %d, want 500", len(res.Operations))
	}
	// The property chain is intact well below the depth limit: memoisation,
	// not the budget, kept the conversion small. (Each level is marked
	// Truncated, correctly: its allOf reaches past the depth limit.)
	node := opByID(t, res, "POST /p0").Body.Content["application/json"]
	for i := 0; i < 10; i++ {
		if node == nil || node.Properties["a"] == nil {
			t.Fatalf("level %d was cut: %+v", i, node)
		}
		node = node.Properties["a"]
	}
}

func TestSecuritySchemesAreParsed(t *testing.T) {
	res := parse(t, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "components":{"securitySchemes":{
	    "jwt":{"type":"http","scheme":"Bearer","bearerFormat":"JWT"},
	    "key":{"type":"apiKey","in":"header","name":"X-Api-Key"}}},"paths":{}}`)
	if s := res.SecuritySchemes["jwt"]; s.Type != "http" || s.Scheme != "bearer" || s.BearerFormat != "JWT" {
		t.Errorf("jwt = %+v", s)
	}
	if s := res.SecuritySchemes["key"]; s.In != "header" || s.Name != "X-Api-Key" {
		t.Errorf("key = %+v", s)
	}
}

// A Swagger 2.0 document converts into the same model: base path, body and
// form parameters, inline parameter types, definitions and security.
func TestSwagger2IsConverted(t *testing.T) {
	res, err := Parse([]byte(`{"swagger":"2.0","info":{"title":"legacy","version":"1"},
	  "host":"prod.example.com","basePath":"/api","schemes":["https"],
	  "consumes":["application/json"],
	  "securityDefinitions":{"basic":{"type":"basic"},"key":{"type":"apiKey","in":"header","name":"X-Key"}},
	  "security":[{"key":[]}],
	  "definitions":{"Pet":{"type":"object","required":["name"],"properties":{
	    "id":{"type":"integer","readOnly":true},"name":{"type":"string"}}}},
	  "parameters":{"Limit":{"name":"limit","in":"query","type":"integer","maximum":50}},
	  "paths":{
	    "/pets/{petId}":{
	      "parameters":[{"name":"petId","in":"path","required":true,"type":"string","format":"uuid"}],
	      "get":{"parameters":[{"$ref":"#/parameters/Limit"}],"security":[]},
	      "put":{"parameters":[{"name":"pet","in":"body","required":true,"schema":{"$ref":"#/definitions/Pet"}}]}},
	    "/pets/{petId}/photo":{"post":{"consumes":["multipart/form-data"],"parameters":[
	      {"name":"petId","in":"path","required":true,"type":"string"},
	      {"name":"file","in":"formData","type":"file","required":true},
	      {"name":"caption","in":"formData","type":"string"}]}}}}`),
		"http://localhost:8080", model.Source{Kind: model.SourceOpenAPIFile, Ref: "t"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	get := opByID(t, res, "GET /pets/{petId}")
	if get.BaseURL != "http://localhost:8080/api" {
		t.Errorf("base = %q: the target keeps its origin and the document gives its path", get.BaseURL)
	}
	if get.Security == nil || len(get.Security) != 0 {
		t.Errorf("security: [] must mean public, got %+v", get.Security)
	}
	params := map[string]model.Parameter{}
	for _, p := range get.Parameters {
		params[p.Name] = p
	}
	if s := params["petId"].Schema; s == nil || s.Format != "uuid" {
		t.Errorf("path-item parameter type lost: %+v", params["petId"])
	}
	if s := params["limit"].Schema; s == nil || s.Type != "integer" || *s.Maximum != 50 {
		t.Errorf("referenced parameter type lost: %+v", params["limit"])
	}
	put := opByID(t, res, "PUT /pets/{petId}")
	if !put.DeclaresAuthRequired() {
		t.Errorf("root security not applied to PUT: %+v", put.Security)
	}
	pet := put.Body.Content["application/json"]
	if pet == nil || !pet.Properties["id"].ReadOnly || pet.Required[0] != "name" {
		t.Fatalf("body parameter not converted: %+v", pet)
	}
	for _, p := range put.Parameters {
		if p.In == "body" {
			t.Errorf("a body parameter stayed a parameter: %+v", p)
		}
	}
	photo := opByID(t, res, "POST /pets/{petId}/photo").Body
	form := photo.Content["multipart/form-data"]
	if form == nil || form.Properties["file"].Format != "binary" || !photo.Required {
		t.Fatalf("form fields not converted: %+v", photo)
	}
	if s := res.SecuritySchemes["basic"]; s.Type != "http" || s.Scheme != "basic" {
		t.Errorf("basic scheme = %+v", s)
	}
	if !strings.Contains(strings.Join(res.Warnings, "\n"), "keeping only its path") {
		t.Errorf("the document's host was not reported as replaced: %v", res.Warnings)
	}
}

func TestUnsupportedSwaggerVersionIsRefused(t *testing.T) {
	_, err := Parse([]byte(`{"swagger":"1.2","paths":{}}`), "https://x.test", model.Source{})
	if err == nil {
		t.Fatal("Swagger 1.2 was accepted")
	}
}

// A recipe stores operations without their schemas.
func TestRecipeOmitsSchemas(t *testing.T) {
	res := parse(t, `{"openapi":"3.0.0","info":{"title":"t","version":"1"},
	  "paths":{"/a/{id}":{"get":{"parameters":[{"name":"id","in":"path","schema":{"type":"string"}}]}}}}`)
	r := model.RecipeOperationOf(opByID(t, res, "GET /a/{id}"))
	if r.Parameters[0].Schema != nil {
		t.Error("recipe kept a schema")
	}
	if opByID(t, res, "GET /a/{id}").Parameters[0].Schema == nil {
		t.Error("taking a recipe modified the operation")
	}
}

// A security value that is not a list of objects — a YAML author's missing
// dash — states nothing. It must never read as `security: []`, which would
// declare the route public and switch off the missing-authentication check.
func TestMalformedSecurityIsUnstatedNotPublic(t *testing.T) {
	for name, doc := range map[string]string{
		"root map":       `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"security":{"bearer":[]},"paths":{"/a":{"get":{}}}}`,
		"operation list": `{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"security":["bearer"]}}}}`,
	} {
		res := parse(t, doc)
		op := opByID(t, res, "GET /a")
		if op.Security != nil || op.DeclaresPublic() {
			t.Errorf("%s: security = %#v, want unstated", name, op.Security)
		}
		if !strings.Contains(strings.Join(res.Warnings, "\n"), "security") {
			t.Errorf("%s: no warning: %v", name, res.Warnings)
		}
	}
}

// "get:" with nothing under it in YAML is an operation that declares nothing.
func TestEmptyOperationIsKept(t *testing.T) {
	res := parse(t, "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get:\n")
	opByID(t, res, "GET /a")
}

// An unquoted "swagger: 2.0" is a YAML number.
func TestNumericVersionFieldIsRead(t *testing.T) {
	res := parse(t, "swagger: 2.0\ninfo: {title: t, version: '1'}\npaths:\n  /a:\n    get: {}\n")
	opByID(t, res, "GET /a")
}

// A Swagger 2.0 path item that is an external reference is refused and
// recorded, as it is in a 3.x document.
func TestSwagger2PathItemReferenceIsRecorded(t *testing.T) {
	res := parse(t, `{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{"/a":{"$ref":"https://evil.test/a.json"}}}`)
	if len(res.ExternalRefs) != 1 {
		t.Errorf("external refs = %v", res.ExternalRefs)
	}
}

// An operation's form field replaces a path-level one of the same name.
func TestSwagger2FormFieldsAreDeduplicated(t *testing.T) {
	res := parse(t, `{"swagger":"2.0","info":{"title":"t","version":"1"},"paths":{"/a":{
	  "parameters":[{"name":"f","in":"formData","type":"string","required":true}],
	  "post":{"parameters":[{"name":"f","in":"formData","type":"integer","required":true}]}}}}`)
	s := opByID(t, res, "POST /a").Body.Content["application/x-www-form-urlencoded"]
	if len(s.Required) != 1 || s.Properties["f"].Type != "integer" {
		t.Errorf("form = required %v, f %+v", s.Required, s.Properties["f"])
	}
}
