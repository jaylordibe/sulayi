package openapi

import "strings"

// convertSwagger2 rewrites a decoded Swagger 2.0 document into the OpenAPI 3.0
// shape Parse reads, so both formats share one parser, one resolver and one
// set of limits. It changes only what differs between the two:
//
//   - host, basePath and schemes become one server entry, which resolveBase
//     then treats like any other: the target the operator named keeps its
//     origin, and the document contributes only its path;
//   - a "body" parameter becomes a requestBody under each consumed media type;
//   - "formData" parameters become one object schema under the form media type;
//   - a non-body parameter's inline type moves under "schema";
//   - securityDefinitions become components.securitySchemes.
//
// Schema references ("#/definitions/...") are left as they are: the resolver
// follows any local pointer, so they resolve against the original document.
// A parameter reference that cannot be resolved here is passed through
// unchanged, so the resolver refuses and records it exactly as it would in a
// 3.x document. Conversion spends the same work budget as parsing.
func convertSwagger2(root map[string]any, src *resolver) map[string]any {
	out := map[string]any{}
	for k, v := range root {
		out[k] = v
	}
	delete(out, "swagger")
	out["openapi"] = "3.0.0"

	if host := str(root["host"]); host != "" || str(root["basePath"]) != "" {
		url := str(root["basePath"])
		if host != "" {
			scheme := "https"
			if schemes, ok := root["schemes"].([]any); ok && len(schemes) > 0 {
				if s := str(schemes[0]); s != "" {
					scheme = s
				}
			}
			url = scheme + "://" + host + url
		}
		out["servers"] = []any{map[string]any{"url": url}}
	}

	comps := map[string]any{}
	if defs, ok := root["securityDefinitions"].(map[string]any); ok {
		schemes := map[string]any{}
		for name, raw := range defs {
			def, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			switch str(def["type"]) {
			case "basic":
				schemes[name] = map[string]any{"type": "http", "scheme": "basic"}
			case "apiKey":
				schemes[name] = map[string]any{"type": "apiKey", "in": def["in"], "name": def["name"]}
			case "oauth2":
				schemes[name] = map[string]any{"type": "oauth2"}
			}
		}
		comps["securitySchemes"] = schemes
	}
	out["components"] = comps

	globalConsumes := mediaTypes(root["consumes"])
	paths, _ := root["paths"].(map[string]any)
	newPaths := map[string]any{}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok || !src.charge(1) {
			continue
		}
		newItem := map[string]any{}
		// A path item that is a reference is kept for the parser, which
		// resolves or refuses and records it like any other.
		if ref, isRef := item["$ref"]; isRef {
			newItem["$ref"] = ref
		}
		shared, sharedBody, sharedForm := convertParams(src, item["parameters"])
		if len(shared) > 0 {
			newItem["parameters"] = shared
		}
		for method, rawOp := range item {
			if !httpMethods[strings.ToLower(method)] {
				continue
			}
			op, ok := rawOp.(map[string]any)
			if !ok {
				newItem[method] = rawOp
				continue
			}
			newOp := map[string]any{}
			for k, v := range op {
				newOp[k] = v
			}
			params, body, form := convertParams(src, op["parameters"])
			if body == nil {
				body = sharedBody
			}
			form = mergeForm(sharedForm, form)
			delete(newOp, "parameters")
			if len(params) > 0 {
				newOp["parameters"] = params
			}
			consumes := mediaTypes(op["consumes"])
			if len(consumes) == 0 {
				consumes = globalConsumes
			}
			if rb := requestBody(body, form, consumes); rb != nil {
				newOp["requestBody"] = rb
			}
			newItem[method] = newOp
		}
		newPaths[path] = newItem
	}
	out["paths"] = newPaths
	return out
}

// convertParams splits a 2.0 parameter list into 3.0 parameters, the body
// parameter and the form fields.
func convertParams(src *resolver, v any) (params []any, body map[string]any, form []map[string]any) {
	list, _ := v.([]any)
	for _, raw := range list {
		if !src.charge(1) {
			return params, body, form
		}
		p, _, ok := src.deref(raw)
		if !ok {
			// External or broken: keep it for the main resolver to record.
			params = append(params, raw)
			continue
		}
		switch str(p["in"]) {
		case "body":
			body = p
		case "formData":
			form = append(form, p)
		default:
			np := map[string]any{"name": p["name"], "in": p["in"], "required": p["required"]}
			np["schema"] = inlineSchema(p)
			params = append(params, np)
		}
	}
	return params, body, form
}

// inlineSchema lifts a 2.0 parameter's inline type keywords into a schema.
func inlineSchema(p map[string]any) map[string]any {
	s := map[string]any{}
	for _, k := range []string{"type", "format", "enum", "items", "minimum", "maximum",
		"minLength", "maxLength", "pattern", "default"} {
		if v, ok := p[k]; ok {
			s[k] = v
		}
	}
	if s["type"] == "file" {
		s["type"], s["format"] = "string", "binary"
	}
	return s
}

// requestBody builds a 3.0 requestBody from a body parameter or form fields.
func requestBody(body map[string]any, form []map[string]any, consumes []string) map[string]any {
	content := map[string]any{}
	required := false
	switch {
	case body != nil:
		required = body["required"] == true
		if len(consumes) == 0 {
			consumes = []string{"application/json"}
		}
		for _, mt := range consumes {
			content[mt] = map[string]any{"schema": body["schema"]}
		}
	case len(form) > 0:
		props := map[string]any{}
		var req []any
		hasFile := false
		for _, f := range form {
			name := str(f["name"])
			if name == "" {
				continue
			}
			s := inlineSchema(f)
			if s["format"] == "binary" {
				hasFile = true
			}
			props[name] = s
			if f["required"] == true {
				req = append(req, name)
				required = true
			}
		}
		mt := "application/x-www-form-urlencoded"
		if hasFile || containsString(consumes, "multipart/form-data") {
			mt = "multipart/form-data"
		}
		schema := map[string]any{"type": "object", "properties": props}
		if len(req) > 0 {
			schema["required"] = req
		}
		content[mt] = map[string]any{"schema": schema}
	default:
		return nil
	}
	return map[string]any{"required": required, "content": content}
}

// maxConsumes bounds the media types one operation's body is declared under.
// Each becomes a copy of the body in the converted document, so the list is
// a multiplier a hostile document controls.
const maxConsumes = 8

// mediaTypes reads a consumes list, lower-cased, de-duplicated and bounded.
func mediaTypes(v any) []string {
	list, _ := v.([]any)
	seen := map[string]bool{}
	var out []string
	for _, e := range list {
		s, ok := e.(string)
		s = strings.ToLower(strings.TrimSpace(s))
		if !ok || s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == maxConsumes {
			break
		}
	}
	return out
}

// mergeForm combines path-level and operation form fields; an operation's
// field replaces a path-level field of the same name, as for parameters.
func mergeForm(shared, own []map[string]any) []map[string]any {
	defined := map[string]bool{}
	for _, f := range own {
		defined[str(f["name"])] = true
	}
	out := append([]map[string]any(nil), own...)
	for _, f := range shared {
		if !defined[str(f["name"])] {
			out = append(out, f)
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}
