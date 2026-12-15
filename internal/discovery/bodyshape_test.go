package discovery

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/model"
)

func TestBodyShapeKeepsNamesAndTypesNeverValues(t *testing.T) {
	b := bodyShape("application/json; charset=utf-8",
		[]byte(`{"email":"alice@example.com","password":"hunter2-secret","age":41,"score":9.5,
		  "admin":false,"tags":["x"],"profile":{"bio":"private text"},"note":null}`))
	s := b.Content["application/json"]
	if s == nil || s.Type != "object" {
		t.Fatalf("shape = %+v", b)
	}
	want := map[string]string{"email": "string", "password": "string", "age": "integer",
		"score": "number", "admin": "boolean", "tags": "array", "profile": "object"}
	for name, typ := range want {
		if p := s.Properties[name]; p == nil || p.Type != typ {
			t.Errorf("%s = %+v, want %s", name, p, typ)
		}
	}
	if !s.Properties["note"].Nullable {
		t.Error("null not recorded as nullable")
	}
	dump := strings.ToLower(fmtSchema(s))
	for _, leaked := range []string{"alice", "hunter2", "41", "private text"} {
		if strings.Contains(dump, leaked) {
			t.Errorf("a value leaked into the shape: %q in %s", leaked, dump)
		}
	}
}

// An object keyed by data — e-mail addresses, ids, tokens — is a map, and its
// keys are values: none of them is kept.
func TestBodyShapeDropsDataKeys(t *testing.T) {
	for _, body := range []string{
		`{"alice@example.com":{"role":"admin"}}`,
		`{"8f14e45fceea167a5a36dedd4bea2543":1}`,
		`{"10293":true,"10294":false}`,
	} {
		s := bodyShape("application/json", []byte(body)).Content["application/json"]
		if len(s.Properties) != 0 || !s.Truncated {
			t.Errorf("%s kept keys: %+v", body, s.Properties)
		}
	}
}

func TestBodyShapeForms(t *testing.T) {
	b := bodyShape("application/x-www-form-urlencoded", []byte("name=Bob&password=pw&a%40b.com=1"))
	s := b.Content["application/x-www-form-urlencoded"]
	if s.Properties["name"] == nil || s.Properties["password"] == nil || len(s.Properties) != 2 {
		t.Errorf("form shape = %+v", s.Properties)
	}
	if b := bodyShape("multipart/form-data; boundary=x", []byte("--x\r\n...")); b == nil ||
		b.Content["multipart/form-data"] != nil {
		t.Errorf("multipart = %+v, want media type only", b)
	}
	if bodyShape("application/json", []byte("  ")) != nil {
		t.Error("an empty body produced a shape")
	}
	if bodyShape("application/json", []byte("{not json")) != nil {
		t.Error("invalid JSON produced a shape")
	}
}

func TestHARContributesBodyShapes(t *testing.T) {
	har := `{"log":{"entries":[
	  {"request":{"method":"POST","url":"https://app.test/api/orders",
	    "postData":{"mimeType":"application/json","text":"{\"sku\":\"A-1\",\"qty\":2}"}}},
	  {"request":{"method":"POST","url":"https://app.test/api/orders","postData":{"mimeType":"application/json","text":"{\"sku\":\"B\"}"}}}]}}`
	res, err := ParseHAR([]byte(har), "https://app.test")
	if err != nil || len(res.Operations) != 1 {
		t.Fatalf("ParseHAR = %+v, %v", res, err)
	}
	s := res.Operations[0].Body.Content["application/json"]
	if s.Properties["qty"].Type != "integer" || s.Properties["sku"].Type != "string" {
		t.Errorf("body shape = %+v", s.Properties)
	}
	if strings.Contains(fmtSchema(s), "A-1") {
		t.Error("a recorded value was kept")
	}
}

func fmtSchema(s *model.Schema) string {
	b, _ := json.Marshal(s)
	return string(b)
}
