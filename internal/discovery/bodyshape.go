package discovery

import (
	"bytes"
	"encoding/json"
	"mime"
	"net/url"
	"sort"
	"strings"

	"github.com/jaylordibe/sulayi/internal/model"
)

// Bounds on what one observed request body may contribute.
const (
	maxShapeBytes      = 1 << 20
	maxShapeDepth      = 6
	maxShapeProperties = 64
)

// bodyShape reduces an observed request body to its shape: the media type,
// and for JSON or a URL-encoded form the property names and JSON types. No
// value is kept — not as an example, not as an enum — because a recorded body
// is the operator's own data, often with credentials or personal data in it.
//
// A property name is kept only if it looks like a name: an object keyed by
// identifiers or e-mail addresses is a map of data, and its keys are values.
// Anything that is not JSON or a form contributes its media type only.
func bodyShape(contentType string, data []byte) *model.Body {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = ""
	}
	mt = strings.ToLower(mt)
	if len(data) > maxShapeBytes {
		if mt == "" {
			return nil
		}
		return &model.Body{Observed: true, Content: map[string]*model.Schema{mt: nil}}
	}
	switch {
	case mt == "application/json" || strings.HasSuffix(mt, "+json") ||
		(mt == "" && (bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")))):
		var v any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if dec.Decode(&v) != nil {
			return nil
		}
		if mt == "" {
			mt = "application/json"
		}
		return &model.Body{Observed: true, Content: map[string]*model.Schema{mt: jsonShape(v, 0)}}
	case mt == "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(data))
		if err != nil {
			return &model.Body{Observed: true, Content: map[string]*model.Schema{mt: nil}}
		}
		s := &model.Schema{Type: "object", Properties: map[string]*model.Schema{}}
		for _, name := range sortedNames(values) {
			if len(s.Properties) >= maxShapeProperties {
				break
			}
			s.Properties[name] = &model.Schema{Type: "string"}
		}
		return &model.Body{Observed: true, Content: map[string]*model.Schema{mt: s}}
	case mt != "":
		return &model.Body{Observed: true, Content: map[string]*model.Schema{mt: nil}}
	}
	return nil
}

func jsonShape(v any, depth int) *model.Schema {
	if depth > maxShapeDepth {
		return &model.Schema{Truncated: true}
	}
	switch val := v.(type) {
	case map[string]any:
		s := &model.Schema{Type: "object"}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !propertyName(k) {
				// One data-like key means the object is a map of data:
				// none of its keys are names.
				return &model.Schema{Type: "object", Truncated: true}
			}
		}
		for _, k := range keys {
			if len(s.Properties) >= maxShapeProperties {
				s.Truncated = true
				break
			}
			if s.Properties == nil {
				s.Properties = map[string]*model.Schema{}
			}
			s.Properties[k] = jsonShape(val[k], depth+1)
		}
		return s
	case []any:
		s := &model.Schema{Type: "array"}
		if len(val) > 0 {
			s.Items = jsonShape(val[0], depth+1)
		}
		return s
	case string:
		return &model.Schema{Type: "string"}
	case json.Number:
		if strings.ContainsAny(val.String(), ".eE") {
			return &model.Schema{Type: "number"}
		}
		return &model.Schema{Type: "integer"}
	case bool:
		return &model.Schema{Type: "boolean"}
	case nil:
		return &model.Schema{Nullable: true}
	}
	return nil
}

// propertyName reports whether a key reads as a property name rather than a
// value: the query-parameter name shape, not token-like, not mostly digits.
func propertyName(k string) bool {
	if !queryName.MatchString(k) || strings.ContainsAny(k, "@") {
		return false
	}
	if tokenSegment.MatchString(k) && strings.ContainsAny(k, "0123456789") {
		return false
	}
	digits := 0
	for _, r := range k {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits*2 <= len(k)
}

func sortedNames(values url.Values) []string {
	var out []string
	for name := range values {
		if propertyName(name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// mergeBody gives op the observed body shape when no source declared one. A
// declared body — from a specification or an adapter — is the authority and
// is never replaced by what a front end was seen sending.
func mergeBody(op *model.Operation, b *model.Body) {
	if op.Body == nil && b != nil {
		op.Body = b
	}
}
