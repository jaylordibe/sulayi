// Package synth builds request bodies from an operation's request schema
// (ADR-0029).
//
// It fills what the operator did not give, in order of authority: the
// operator's own values, then the schema's example, its default, its first
// enumerated value, then a value generated from the type and format. It fills
// the required properties only — the smallest body the schema says is valid —
// and it refuses rather than guesses: a property it cannot fill validly (a
// pattern its value does not match, a schema cut short at the parser's limits)
// is named, so the operator can give it a value.
//
// A synthesized body is a proposal, not a fact. It is usable only once the
// application has accepted it; the caller sends it and holds that obligation.
package synth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
)

// maxDepth bounds nesting; the parser already cuts deeper schemas.
const maxDepth = 8

// maxFields bounds the properties one body may be synthesized with. Shared
// references are expanded here, so a schema the parser read cheaply can
// still describe more than any creation body needs.
const maxFields = 256

// maxLength bounds a generated string: a required minimum above it is
// refused, not met.
const maxLength = 1024

// authorityField names a property that says whose a record is or what it may
// do. No example, default or enumerated value is allowed to decide it: the
// specification's "123" or enum's "admin" would create a record owned by, or
// privileged as, someone the run does not control. The operator gives it,
// usually as { self: true }.
var authorityField = regexp.MustCompile(`(?i)^(?:(?:owner|user|tenant|account|org|organization|organisation|customer|member|creator|author)_?ids?|owner|tenant|roles?|permissions?|scopes?|is_?admin|admin)$`)

// Marker is a value unique to one synthesized body, carried in every string
// it generates, so data Sulayi created is recognisable and two creations do
// not collide on a unique field such as an email address.
type Marker string

// NewMarker returns a random marker.
func NewMarker() Marker {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return Marker(hex.EncodeToString(b))
}

// Unfillable names the properties a body could not be completed with.
type Unfillable struct {
	Fields []string
	Why    []string
}

func (u *Unfillable) Error() string {
	parts := make([]string, len(u.Fields))
	for i, f := range u.Fields {
		parts[i] = f + " (" + u.Why[i] + ")"
	}
	return "no valid value could be synthesized for " + strings.Join(parts, ", ")
}

// Body completes given into a JSON object valid for schema: every required
// property not given is filled. It returns the body and the names of the
// properties it synthesized, in order.
func Body(schema *model.Schema, given map[string]any, m Marker) (map[string]any, []string, error) {
	if schema == nil || (schema.Type != "" && schema.Type != "object") {
		return nil, nil, fmt.Errorf("the request body is not declared as a JSON object")
	}
	u := &Unfillable{}
	out := map[string]any{}
	for k, v := range given {
		out[k] = v
	}
	var filled []string
	if len(schema.Required) == 0 {
		// A specification that marks nothing required has usually left
		// "required" out, not made every field optional: a body of nothing
		// is rarely what the creation takes. Its writable top-level
		// properties are filled instead.
		all := *schema
		for name, p := range schema.Properties {
			if p != nil && !p.ReadOnly {
				all.Required = append(all.Required, name)
			}
		}
		// None of them is actually required, so one that cannot be filled
		// is left out rather than failing the body.
		trial := &Unfillable{}
		fillObject(&all, map[string]any{}, "", m, 0, trial, new([]string))
		skip := map[string]bool{}
		for _, f := range trial.Fields {
			skip[strings.SplitN(f, ".", 2)[0]] = true
		}
		kept := all.Required[:0]
		for _, name := range all.Required {
			if !skip[name] {
				kept = append(kept, name)
			}
		}
		all.Required = kept
		schema = &all
	}
	fillObject(schema, out, "", m, 0, u, &filled)
	if len(u.Fields) > 0 {
		return nil, nil, u
	}
	if len(filled) > maxFields {
		return nil, nil, fmt.Errorf("the request schema describes %d required fields, more than a "+
			"creation body is synthesized with (%d)", len(filled), maxFields)
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("the request schema requires no field and none was given, so there " +
			"is nothing to send")
	}
	return out, filled, nil
}

func fillObject(s *model.Schema, into map[string]any, path string, m Marker, depth int, u *Unfillable, filled *[]string) {
	req := append([]string(nil), s.Required...)
	sort.Strings(req)
	for _, name := range req {
		if _, ok := into[name]; ok {
			continue
		}
		field := name
		if path != "" {
			field = path + "." + name
		}
		ps := s.Properties[name]
		if ps == nil {
			u.Fields, u.Why = append(u.Fields, field), append(u.Why, "required but not described")
			continue
		}
		if ps.ReadOnly {
			continue
		}
		if authorityField.MatchString(name) {
			u.Fields, u.Why = append(u.Fields, field), append(u.Why, "it says whose the record is or what it "+
				"may do, which only the operator can decide")
			continue
		}
		if len(*filled) > maxFields {
			u.Fields, u.Why = append(u.Fields, field), append(u.Why, "the body is too large to synthesize")
			return
		}
		v, why := value(ps, field, m, depth+1, u, filled)
		if why != "" {
			u.Fields, u.Why = append(u.Fields, field), append(u.Why, why)
			continue
		}
		into[name] = v
		*filled = append(*filled, field)
	}
}

// unique are formats that usually name something unique — an account's email,
// a record's id — where a specification's one example, sent by every identity,
// would collide; a generated, marked value is used instead.
var unique = map[string]bool{"email": true, "uuid": true, "hostname": true, "uri": true, "url": true}

// value is one property's value, or why there is none.
func value(s *model.Schema, field string, m Marker, depth int, u *Unfillable, filled *[]string) (any, string) {
	if s.Truncated {
		return nil, "its schema was cut short when the document was read"
	}
	if depth > maxDepth {
		return nil, "nested too deeply"
	}
	if !unique[s.Format] {
		for _, c := range []any{s.Example, s.Default} {
			if c != nil && fits(s, c) && valid(s, c) && inert(c) {
				return c, ""
			}
		}
	}
	if len(s.Enum) > 0 {
		for _, e := range s.Enum {
			if e != nil && fits(s, e) && inert(e) {
				return e, ""
			}
		}
		return nil, "none of its enumerated values can be sent"
	}
	switch s.Type {
	case "object", "":
		if s.Type == "" && len(s.Properties) == 0 {
			return nil, "its type is not declared"
		}
		obj := map[string]any{}
		fillObject(s, obj, field, m, depth, u, filled)
		return obj, ""
	case "array":
		if s.Items == nil {
			return []any{}, ""
		}
		item, why := value(s.Items, field+"[0]", m, depth+1, u, filled)
		if why != "" {
			return nil, why
		}
		return []any{item}, ""
	case "boolean":
		return false, ""
	case "integer", "number":
		return number(s), ""
	case "string":
		v := str(s, m)
		if valid(s, v) {
			return v, ""
		}
		if !unique[s.Format] {
			// A pattern often asks for a number or a code in a string; a few
			// neutral candidates cover the common shapes before giving up.
			for _, c := range []string{"1", "1.00", "a", "A", "sulayi"} {
				if valid(s, c) {
					return c, ""
				}
			}
		}
		return nil, "its pattern or length admits no generated value"
	}
	return nil, "type " + s.Type + " is not supported"
}

func number(s *model.Schema) any {
	n := 1.0
	if s.Minimum != nil && *s.Minimum > n {
		n = *s.Minimum
	}
	if s.Maximum != nil && *s.Maximum < n {
		n = *s.Maximum
	}
	if s.Type == "integer" {
		return int64(math.Ceil(n))
	}
	return n
}

// fits reports whether a specification's value has the property's type.
func fits(s *model.Schema, v any) bool {
	switch v.(type) {
	case string:
		return s.Type == "string" || s.Type == ""
	case bool:
		return s.Type == "boolean"
	case json.Number, float64, int, int64:
		if s.Type == "integer" {
			_, err := strconv.ParseInt(fmt.Sprint(v), 10, 64)
			return err == nil
		}
		return s.Type == "number"
	}
	// An object or array example is not taken whole: its parts are filled
	// and checked like any other.
	return false
}

// inert reports whether a specification's string could reach nobody: not an
// address, a URL or a host name. Documentation examples are often real ones,
// and the application may write to them.
func inert(v any) bool {
	str, ok := v.(string)
	if !ok {
		return true
	}
	return !strings.ContainsAny(str, "@/:") && !hostLike.MatchString(str)
}

var hostLike = regexp.MustCompile(`(?i)^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// str generates a string for a format, marked so it is recognisable. Hosts and
// addresses are reserved for documentation (RFC 2606, RFC 5737), so nothing
// synthesized points anywhere real.
func str(s *model.Schema, m Marker) string {
	switch s.Format {
	case "email":
		return "sulayi-" + string(m) + "@example.com"
	case "uuid":
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
		h := hex.EncodeToString(b)
		return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	case "date-time":
		return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	case "date":
		return time.Now().UTC().Format("2006-01-02")
	case "uri", "url":
		return "https://example.com/sulayi-" + string(m)
	case "hostname":
		return "sulayi-" + string(m) + ".example.com"
	case "ipv4":
		return "192.0.2.1"
	case "ipv6":
		return "2001:db8::1"
	case "password":
		return "Sulayi-" + string(m) + "-Pw1!"
	}
	v := "sulayi-" + string(m)
	if s.MaxLength != nil && len(v) > *s.MaxLength {
		v = v[:*s.MaxLength]
	}
	if s.MinLength != nil && len(v) < *s.MinLength && *s.MinLength <= maxLength {
		v += strings.Repeat("x", *s.MinLength-len(v))
	}
	return v
}

// valid checks a candidate against the constraints synth understands. A
// pattern the regexp engine cannot compile is treated as unsatisfied, so the
// property is refused rather than guessed.
func valid(s *model.Schema, v any) bool {
	str, isStr := v.(string)
	if !isStr {
		return true
	}
	if s.MinLength != nil && len(str) < *s.MinLength {
		return false
	}
	if s.MaxLength != nil && len(str) > *s.MaxLength {
		return false
	}
	if s.Pattern != "" {
		re, err := regexp.Compile(s.Pattern)
		if err != nil || !re.MatchString(str) {
			return false
		}
	}
	return true
}
