package openapi

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
)

// maxSchemaDepth bounds how deeply one schema nests before it is cut short.
// Legitimate request bodies nest a handful of levels; the bound exists so a
// hostile document cannot make conversion, or anything that later walks the
// result, recurse without limit.
const maxSchemaDepth = 24

// maxWork bounds the elements converted from one document: schema nodes,
// properties, enum and required entries, parameters, media types, security
// requirements and operations, each counted every time a reference expands
// it. Shared schema references are converted once (memoised), so ordinary
// reuse costs little; this is the bound on a document built to multiply work
// through references the memo does not cover — whole path items, request
// bodies, allOf merges. A document over it is refused.
const maxWork = 1_000_000

// maxEnumValues bounds the enum values kept per schema.
const maxEnumValues = 256

// maxPatternLen bounds a kept regular expression.
const maxPatternLen = 1024

// resolver resolves local references in one decoded document and converts
// schemas into the model. It is the one place a "$ref" is followed.
//
// Only local "#/" pointers are resolved. Every other reference is refused and
// recorded: resolving it would make Sulayi a second, unguarded network and
// filesystem client driven by a document the target may have served.
type resolver struct {
	root     map[string]any
	external []string
	warns    []string
	work     int
	deadline time.Time
	// memo holds each reference's conversion, made the first time it is
	// reached. Where a cycle or the depth limit cut that conversion short,
	// the cut depends on the path it was first reached by; Parse walks paths
	// and methods in sorted order, so that path — and the result — is the
	// same on every run.
	memo map[string]*model.Schema
	// lossy is set once alternatives were reduced to the first.
	lossy bool
	// exhausted is set once the work budget or the deadline ran out; late
	// says it was the deadline.
	exhausted bool
	late      bool
}

func newResolver(root map[string]any, deadline time.Time) *resolver {
	return &resolver{root: root, deadline: deadline, memo: map[string]*model.Schema{}}
}

// charge spends n units of the work budget and reports whether conversion may
// continue. The deadline is checked every few thousand units, so a slow
// element cannot outrun it for long.
func (r *resolver) charge(n int) bool {
	if r.exhausted {
		return false
	}
	before := r.work
	r.work += n
	if r.work > maxWork {
		r.exhausted = true
		return false
	}
	if before/4096 != r.work/4096 && !r.deadline.IsZero() && time.Now().After(r.deadline) {
		r.exhausted, r.late = true, true
		return false
	}
	return true
}

// deref follows a chain of references from v to an object. It returns the
// object, the last reference followed (empty when v was not a reference), and
// whether resolution succeeded. A refused or broken reference is recorded.
func (r *resolver) deref(v any) (map[string]any, string, bool) {
	ref := ""
	for depth := 0; ; depth++ {
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, ref, false
		}
		next, isRef := obj["$ref"].(string)
		if !isRef {
			return obj, ref, true
		}
		if depth >= maxRefDepth {
			r.warns = append(r.warns, "unresolved local reference: "+sanitize(next))
			return nil, ref, false
		}
		if !strings.HasPrefix(next, "#/") {
			r.external = append(r.external, sanitize(next))
			return nil, ref, false
		}
		target, found := r.pointer(next)
		if !found {
			r.warns = append(r.warns, "unresolved local reference: "+sanitize(next))
			return nil, ref, false
		}
		ref = next
		v = target
	}
}

// pointer resolves a local JSON pointer (RFC 6901) in the document.
func (r *resolver) pointer(ref string) (any, bool) {
	var cur any = r.root
	for _, raw := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			cur = node[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// schema converts a schema object, resolving references. stack holds the
// references being converted on this path, so a cycle ends in a Truncated
// node instead of recursing.
func (r *resolver) schema(v any, depth int, stack map[string]bool) *model.Schema {
	if v == nil {
		return nil
	}
	if obj, ok := v.(map[string]any); ok {
		if ref, isRef := obj["$ref"].(string); isRef {
			if stack[ref] {
				return &model.Schema{Truncated: true}
			}
			if s, done := r.memo[ref]; done {
				return s
			}
			target, last, ok := r.deref(obj)
			if !ok {
				return nil
			}
			if stack[last] {
				return &model.Schema{Truncated: true}
			}
			stack[ref], stack[last] = true, true
			s := r.schema(target, depth+1, stack)
			delete(stack, ref)
			delete(stack, last)
			if !r.exhausted {
				r.memo[ref] = s
			}
			return s
		}
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if depth > maxSchemaDepth {
		return &model.Schema{Truncated: true}
	}
	if !r.charge(1) {
		return &model.Schema{Truncated: true}
	}

	s := &model.Schema{}
	switch t := obj["type"].(type) {
	case string:
		s.Type = strings.ToLower(sanitize(t))
	case []any:
		// OpenAPI 3.1 writes a nullable type as ["string", "null"]. More
		// than one non-null type keeps the first, as alternatives do.
		for _, e := range t {
			name, _ := e.(string)
			switch {
			case name == "null":
				s.Nullable = true
			case s.Type == "" && name != "":
				s.Type = strings.ToLower(sanitize(name))
			case name != "":
				r.lossy = true
			}
		}
	}
	s.Format = sanitize(str(obj["format"]))
	if p := str(obj["pattern"]); p != "" && len(p) <= maxPatternLen {
		s.Pattern = sanitize(p)
	}
	s.Nullable = s.Nullable || obj["nullable"] == true
	s.ReadOnly = obj["readOnly"] == true
	s.WriteOnly = obj["writeOnly"] == true
	s.Minimum = num(obj["minimum"])
	s.Maximum = num(obj["maximum"])
	s.MinLength = integer(obj["minLength"])
	s.MaxLength = integer(obj["maxLength"])
	s.Example = scalarOrJSON(obj["example"])
	if s.Example == nil {
		// 3.1 replaces example with an examples array.
		if ex, ok := obj["examples"].([]any); ok && len(ex) > 0 {
			s.Example = scalarOrJSON(ex[0])
		}
	}
	s.Default = scalarOrJSON(obj["default"])
	if enum, ok := obj["enum"].([]any); ok {
		if !r.charge(min(len(enum), maxEnumValues)) {
			return s
		}
		for i, e := range enum {
			if i >= maxEnumValues {
				break
			}
			switch val := e.(type) {
			case string:
				s.Enum = append(s.Enum, sanitize(val))
			case json.Number, bool:
				s.Enum = append(s.Enum, val)
			case nil:
				s.Nullable = true
			}
		}
	}
	if req, ok := obj["required"].([]any); ok {
		if !r.charge(len(req)) {
			return s
		}
		for _, e := range req {
			if name, ok := e.(string); ok && name != "" {
				s.Required = append(s.Required, sanitize(name))
			}
		}
	}
	if props, ok := obj["properties"].(map[string]any); ok {
		if !r.charge(len(props)) {
			return s
		}
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if ps := r.schema(props[name], depth+1, stack); ps != nil {
				if s.Properties == nil {
					s.Properties = map[string]*model.Schema{}
				}
				s.Properties[sanitize(name)] = ps
			}
		}
	}
	if items, ok := obj["items"]; ok {
		s.Items = r.schema(items, depth+1, stack)
	}

	if all, ok := obj["allOf"].([]any); ok {
		for _, branch := range all {
			b := r.schema(branch, depth+1, stack)
			// A merge copies the branch's properties and required names, and
			// a memoised branch merged many times costs that many times.
			if b != nil && !r.charge(1+len(b.Properties)+len(b.Required)+len(s.Required)) {
				return s
			}
			mergeSchema(s, b)
		}
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		if alts, ok := obj[key].([]any); ok && len(alts) > 0 {
			// A request must pick one alternative; the first is a valid choice,
			// and the report says the rest were not considered.
			if len(alts) > 1 {
				r.lossy = true
			}
			b := r.schema(alts[0], depth+1, stack)
			if b != nil && !r.charge(1+len(b.Properties)+len(b.Required)+len(s.Required)) {
				return s
			}
			mergeSchema(s, b)
		}
	}
	if s.Type == "" && len(s.Properties) > 0 {
		s.Type = "object"
	}
	return s
}

// mergeSchema folds an allOf branch into s. Branch nodes may be shared, so
// they are read, never modified.
func mergeSchema(s, branch *model.Schema) {
	if branch == nil {
		return
	}
	if s.Type == "" {
		s.Type = branch.Type
	}
	if s.Format == "" {
		s.Format = branch.Format
	}
	if s.Pattern == "" {
		s.Pattern = branch.Pattern
	}
	if s.Enum == nil {
		s.Enum = branch.Enum
	}
	if s.Items == nil {
		s.Items = branch.Items
	}
	if s.Minimum == nil {
		s.Minimum = branch.Minimum
	}
	if s.Maximum == nil {
		s.Maximum = branch.Maximum
	}
	if s.MinLength == nil {
		s.MinLength = branch.MinLength
	}
	if s.MaxLength == nil {
		s.MaxLength = branch.MaxLength
	}
	if s.Example == nil {
		s.Example = branch.Example
	}
	if s.Default == nil {
		s.Default = branch.Default
	}
	s.Nullable = s.Nullable || branch.Nullable
	s.ReadOnly = s.ReadOnly || branch.ReadOnly
	s.WriteOnly = s.WriteOnly || branch.WriteOnly
	s.Truncated = s.Truncated || branch.Truncated
	for name, ps := range branch.Properties {
		if s.Properties == nil {
			s.Properties = map[string]*model.Schema{}
		}
		if _, own := s.Properties[name]; !own {
			s.Properties[name] = ps
		}
	}
	seen := map[string]bool{}
	for _, n := range s.Required {
		seen[n] = true
	}
	for _, n := range branch.Required {
		if !seen[n] {
			s.Required = append(s.Required, n)
			seen[n] = true
		}
	}
}

// body converts a requestBody object.
func (r *resolver) body(v any) *model.Body {
	obj, _, ok := r.deref(v)
	if !ok {
		return nil
	}
	content, _ := obj["content"].(map[string]any)
	if len(content) == 0 {
		return nil
	}
	b := &model.Body{Required: obj["required"] == true, Content: map[string]*model.Schema{}}
	types := make([]string, 0, len(content))
	for mt := range content {
		types = append(types, mt)
	}
	sort.Strings(types)
	for _, mt := range types {
		if !r.charge(1) {
			return b
		}
		media, _ := content[mt].(map[string]any)
		var s *model.Schema
		if media != nil {
			s = r.schema(media["schema"], 0, map[string]bool{})
		}
		b.Content[strings.ToLower(sanitize(mt))] = s
	}
	return b
}

// securitySchemes converts components.securitySchemes.
func (r *resolver) securitySchemes(v any) map[string]model.SecurityScheme {
	schemes, ok := v.(map[string]any)
	if !ok || len(schemes) == 0 {
		return nil
	}
	out := map[string]model.SecurityScheme{}
	for name, raw := range schemes {
		if !r.charge(1) {
			return out
		}
		obj, _, ok := r.deref(raw)
		if !ok {
			continue
		}
		out[sanitize(name)] = model.SecurityScheme{
			Type:         sanitize(str(obj["type"])),
			Scheme:       strings.ToLower(sanitize(str(obj["scheme"]))),
			BearerFormat: sanitize(str(obj["bearerFormat"])),
			In:           strings.ToLower(sanitize(str(obj["in"]))),
			Name:         sanitize(str(obj["name"])),
		}
	}
	return out
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func num(v any) *float64 {
	n, ok := v.(json.Number)
	if !ok {
		return nil
	}
	f, err := n.Float64()
	if err != nil {
		return nil
	}
	return &f
}

func integer(v any) *int {
	n, ok := v.(json.Number)
	if !ok {
		return nil
	}
	i, err := n.Int64()
	if err != nil || i < 0 || i > 1<<31 {
		return nil
	}
	out := int(i)
	return &out
}

// scalarOrJSON keeps an example or default as decoded JSON, sanitizing
// strings. Composite values are kept as they were decoded.
func scalarOrJSON(v any) any {
	if s, ok := v.(string); ok {
		return sanitize(s)
	}
	return v
}
