// Package openapi turns an OpenAPI document into normalized operations and the
// authorization expectations the document declares.
//
// The specification is untrusted input. For one of the reference applications it
// is fetched from the target itself, so a hostile document must not be able to
// make Sulayi read local files or contact other hosts. Only local "#/" pointers
// are resolved; every external $ref is refused and recorded as a coverage gap.
//
// The security-requirement semantics implemented here are the most load-bearing
// rules in the package, and the ones most often got wrong:
//
//   - An operation-level `security` overrides the root-level `security`.
//   - `security: []` means the operation is EXPLICITLY PUBLIC.
//   - A list containing an empty object, e.g. `[{}, {"bearer": []}]`, means
//     authentication is OPTIONAL, so an unauthenticated success is correct
//     behaviour rather than a vulnerability.
//   - Absent `security` means the document said nothing, which is not the same
//     as public and must never be treated as a requirement.
package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/jaylordibe/sulayi/internal/model"
)

// MaxDocumentBytes bounds a specification document.
const MaxDocumentBytes = 16 << 20 // 16 MiB

// maxRefDepth bounds local pointer resolution, defeating reference cycles.
const maxRefDepth = 16

// maxAliases bounds YAML anchor/alias use in a target-supplied document.
//
// A size cap on the input does NOT bound the cost of expansion: alias expansion
// is exponential, so a few hundred bytes of nested anchors can expand to
// hundreds of millions of nodes and wedge the process. A legitimate
// specification uses $ref, not YAML anchors, so a low cap costs nothing real.
const maxAliases = 64

// maxExpandedBytes bounds the document AFTER YAML expansion.
const maxExpandedBytes = MaxDocumentBytes

// maxOperations bounds how many operations a document may declare, so a large
// document cannot turn one assessment into an unbounded one.
const maxOperations = 5000

// parseTimeout bounds wall-clock time spent converting a target-supplied
// document, as a backstop to the alias cap.
const parseTimeout = 15 * time.Second

// Result is the outcome of ingesting a document.
type Result struct {
	Operations []model.Operation
	// Version is the declared OpenAPI version.
	Version string
	// Title is the document title, sanitized.
	Title string
	// ExternalRefs lists refused external references, so the report can say what
	// was not resolved rather than silently omitting it.
	ExternalRefs []string
	// Fidelity describes how much the declared security requirements can be
	// trusted.
	Fidelity Fidelity
	// Warnings records recoverable problems, sanitized.
	Warnings []string
	// SecuritySchemes are the document's declared schemes, by name.
	SecuritySchemes map[string]model.SecurityScheme
}

// FidelityLevel grades how trustworthy a document's declared security is as an
// oracle.
type FidelityLevel string

const (
	// FidelityUsable means the document distinguishes protected from public
	// operations, so its declarations carry information.
	FidelityUsable FidelityLevel = "usable"
	// FidelityUniform means every operation carries the same requirement. A
	// generator that stamps one requirement on everything tells us nothing about
	// any individual operation.
	FidelityUniform FidelityLevel = "uniform"
	// FidelitySilent means no operation declares any requirement.
	FidelitySilent FidelityLevel = "silent"
)

// Fidelity is the oracle-quality assessment for a document.
//
// This exists because the specification is not the application. A document that
// marks every operation as requiring authentication, or none of them, produces
// an oracle that is either a wall of false positives or no oracle at all. Grading
// it is what lets the report say so instead of pretending otherwise.
type Fidelity struct {
	Level FidelityLevel
	// Total, Protected, Public and Silent count operations by declaration.
	Total     int
	Protected int
	Public    int
	Silent    int
	// Provenance is declared when the document discriminates, and inferred when
	// its uniformity means we are guessing.
	Provenance model.Provenance
	Detail     string
}

// parameter is one decoded, resolved parameter.
type parameter struct {
	Name     string
	In       string
	Required bool
	Schema   *model.Schema
}

var httpMethods = map[string]bool{
	"get": true, "put": true, "post": true, "delete": true,
	"options": true, "head": true, "patch": true, "trace": true,
}

// Parse ingests a specification document: OpenAPI 3.x, or Swagger 2.0, which
// is converted to the same form first so that one parser describes both.
//
// baseURL is the target's origin, used when the document's servers are relative
// or absent. source records where the document came from, for provenance.
func Parse(raw []byte, baseURL string, source model.Source) (Result, error) {
	if len(raw) == 0 {
		return Result{}, errors.New("openapi: document is empty")
	}
	if len(raw) > MaxDocumentBytes {
		return Result{}, fmt.Errorf("openapi: document exceeds %d bytes", MaxDocumentBytes)
	}

	jsonBytes, err := toJSON(raw)
	if err != nil {
		return Result{}, err
	}

	// Numbers stay as written: an example id above 2^53 must not be rounded
	// into a different id.
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(jsonBytes))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		msg := "not an object"
		if err != nil {
			msg = sanitize(err.Error())
		}
		return Result{}, fmt.Errorf("openapi: document is not valid: %s", msg)
	}
	// One resolver, one work budget and one deadline cover the whole
	// conversion, Swagger 2.0 included: the input size cap does not bound the
	// cost of expanding references, and a document served by the target is
	// hostile input.
	r := newResolver(root, time.Now().Add(parseTimeout))
	version := versionField(root["openapi"])
	if swagger := versionField(root["swagger"]); swagger != "" && version == "" {
		if !strings.HasPrefix(swagger, "2.") {
			return Result{}, fmt.Errorf("openapi: unsupported Swagger version %q", sanitize(swagger))
		}
		root = convertSwagger2(root, r)
		r.root = root
		version = "swagger " + swagger
	} else {
		if version == "" {
			return Result{}, errors.New("openapi: document has no \"openapi\" version field")
		}
		if !strings.HasPrefix(version, "3.") {
			return Result{}, fmt.Errorf("openapi: unsupported version %q; 3.x is required", sanitize(version))
		}
	}

	info, _ := root["info"].(map[string]any)
	res := Result{
		Version: sanitize(version),
		Title:   sanitize(str(info["title"])),
	}
	comps, _ := root["components"].(map[string]any)
	res.SecuritySchemes = r.securitySchemes(comps["securitySchemes"])

	rootSecurity, rootSecurityPresent := root["security"]
	base := resolveBase(root["servers"], baseURL, &res)

	// Paths and methods are walked in sorted order, so that what the budget
	// admits, and how shared references are expanded, is the same on every run.
	paths, _ := root["paths"].(map[string]any)
	for _, path := range sortedKeys(paths) {
		if r.exhausted {
			break
		}
		item, _, ok := r.deref(paths[path])
		if !ok {
			continue
		}
		shared := r.parameters(item["parameters"])
		for _, method := range sortedKeys(item) {
			lower := strings.ToLower(method)
			if !httpMethods[lower] {
				continue
			}
			if len(res.Operations) >= maxOperations {
				return Result{}, fmt.Errorf(
					"openapi: document declares more than the limit of %d operations", maxOperations)
			}
			if !r.charge(1) {
				break
			}
			var opObj map[string]any
			switch v := item[method].(type) {
			case map[string]any:
				opObj = v
			case nil:
				// "get:" with no body in YAML: an operation that declares nothing.
				opObj = map[string]any{}
			default:
				res.Warnings = append(res.Warnings, "an operation could not be decoded")
				continue
			}
			params := withPathParams(r.parameters(opObj["parameters"]), shared)

			m := model.Operation{
				ID:           model.OperationID(lower, path),
				Method:       strings.ToUpper(lower),
				PathTemplate: path,
				BaseURL:      base,
				Parameters:   toModelParams(params, path),
				Body:         r.body(opObj["requestBody"]),
				Deprecated:   opObj["deprecated"] == true,
				Summary:      sanitize(str(opObj["summary"])),
				Sources:      []model.Source{source},
			}
			if opSec, present := opObj["security"]; present {
				m.Security = r.security(opSec)
			} else if rootSecurityPresent {
				m.Security = r.security(rootSecurity)
			}
			res.Operations = append(res.Operations, m)
		}
	}

	// A document too expensive to convert is refused, not half-read: a
	// surface cut at an arbitrary point would be confidently incomplete.
	if r.exhausted {
		if r.late {
			return Result{}, fmt.Errorf("openapi: converting the document exceeded %s and was abandoned", parseTimeout)
		}
		return Result{}, fmt.Errorf("openapi: the document expands to more than %d elements through its "+
			"references, more than any specification needs; it is refused as too expensive to convert", maxWork)
	}
	if r.lossy {
		res.Warnings = append(res.Warnings, "some schemas offer alternatives (oneOf, anyOf or several "+
			"types); only the first is used to build requests")
	}
	res.Warnings = append(res.Warnings, r.warns...)
	res.ExternalRefs = append(res.ExternalRefs, r.external...)

	model.SortOperations(res.Operations)
	sort.Strings(res.ExternalRefs)
	res.ExternalRefs = dedupe(res.ExternalRefs)
	sort.Strings(res.Warnings)
	res.Warnings = dedupe(res.Warnings)
	res.Fidelity = gradeFidelity(res.Operations)
	return res, nil
}

// parameters decodes and resolves a parameters list. A refused external
// reference is recorded by the resolver and contributes no parameter.
func (r *resolver) parameters(v any) []parameter {
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]parameter, 0, len(list))
	for _, raw := range list {
		if !r.charge(1) {
			return out
		}
		obj, _, ok := r.deref(raw)
		if !ok {
			continue
		}
		p := parameter{Name: str(obj["name"]), In: str(obj["in"]), Required: obj["required"] == true}
		if sch, ok := obj["schema"]; ok {
			p.Schema = r.schema(sch, 0, map[string]bool{})
		} else if content, ok := obj["content"].(map[string]any); ok {
			// A parameter may carry its schema under one media type instead.
			for _, mt := range sortedKeys(content) {
				if media, ok := content[mt].(map[string]any); ok {
					p.Schema = r.schema(media["schema"], 0, map[string]bool{})
					break
				}
			}
		}
		out = append(out, p)
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// toJSON accepts either JSON or YAML.
//
// The YAML path is hostile input: for one of the reference applications the
// document is served by the target itself. Three bounds apply, because the input
// size cap alone does not bound expansion cost.
func toJSON(raw []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		return raw, nil
	}
	if n := countAliases(raw); n > maxAliases {
		return nil, fmt.Errorf(
			"openapi: document uses %d YAML aliases, more than the limit of %d; "+
				"alias expansion is exponential and is a denial-of-service vector, and a "+
				"specification should use $ref rather than YAML anchors", n, maxAliases)
	}

	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := yaml.YAMLToJSON(raw)
		done <- result{data, err}
	}()

	select {
	case r := <-done:
		if r.err != nil {
			// The parser echoes a snippet of the untrusted document verbatim,
			// control characters included. Never propagate it raw.
			return nil, fmt.Errorf("openapi: document is neither valid JSON nor valid YAML: %s",
				sanitize(r.err.Error()))
		}
		if len(r.data) > maxExpandedBytes {
			return nil, fmt.Errorf(
				"openapi: document expands to %d bytes, more than the limit of %d",
				len(r.data), maxExpandedBytes)
		}
		return r.data, nil
	case <-time.After(parseTimeout):
		// The conversion goroutine is abandoned rather than leaked indefinitely
		// into the caller's critical path; the process exits after the run.
		return nil, fmt.Errorf("openapi: parsing the document exceeded %s and was abandoned", parseTimeout)
	}
}

// countAliases counts YAML alias nodes ("*name") outside quoted scalars.
//
// It is deliberately a cheap lexical pre-scan rather than a parse: the whole
// point is to decide before handing the document to the parser.
func countAliases(raw []byte) int {
	n := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '\n':
			inSingle, inDouble = false, false
		case c == '*' && !inSingle && !inDouble:
			// An alias follows a delimiter and is followed by a name character.
			if i+1 < len(raw) && isNameByte(raw[i+1]) &&
				(i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t' || raw[i-1] == '\n' ||
					raw[i-1] == '[' || raw[i-1] == '{' || raw[i-1] == ',' || raw[i-1] == '-') {
				n++
			}
		}
	}
	return n
}

func isNameByte(b byte) bool {
	return b == '_' || b == '-' ||
		(b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// withPathParams adds the path item's parameters to an operation's. As
// OpenAPI specifies, an operation's own definition of a parameter — the same
// name in the same location — overrides the path item's.
func withPathParams(own, shared []parameter) []parameter {
	if len(shared) == 0 {
		return own
	}
	defined := map[string]bool{}
	for _, p := range own {
		defined[p.In+"\x00"+p.Name] = true
	}
	out := append([]parameter(nil), own...)
	for _, p := range shared {
		if !defined[p.In+"\x00"+p.Name] {
			out = append(out, p)
		}
	}
	return out
}

// security maps a decoded security list to the model. An empty member is
// preserved, because it is what makes authentication optional.
//
// A value that is not a list of objects — a YAML author's missing dash turns
// the list into a map — declares nothing that can be read. It is recorded as
// unstated (nil) with a warning, never as an empty list: an empty list means
// "explicitly public", and reading a typo as that would switch off the
// missing-authentication check for the route.
func (r *resolver) security(v any) []model.SecurityRequirement {
	if v == nil {
		return []model.SecurityRequirement{}
	}
	list, ok := v.([]any)
	if !ok {
		r.warns = append(r.warns, "a security declaration is not a list and was ignored; the operations it "+
			"covers are treated as stating nothing")
		return nil
	}
	out := make([]model.SecurityRequirement, 0, len(list))
	for _, raw := range list {
		req, ok := raw.(map[string]any)
		if !ok {
			r.warns = append(r.warns, "a security requirement is not an object and was ignored; the "+
				"operations it covers are treated as stating nothing")
			return nil
		}
		if !r.charge(1 + len(req)) {
			return nil
		}
		schemes := make([]string, 0, len(req))
		for name := range req {
			schemes = append(schemes, sanitize(name))
		}
		sort.Strings(schemes)
		out = append(out, model.SecurityRequirement{Schemes: schemes})
	}
	return out
}

// versionField reads the openapi or swagger field, which unquoted YAML
// ("swagger: 2.0") decodes as a number.
func versionField(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case json.Number:
		return val.String()
	}
	return ""
}

// toModelParams converts parameters, and infers path parameters from the path
// template when the document omits them — which real documents frequently do.
func toModelParams(in []parameter, pathTemplate string) []model.Parameter {
	out := make([]model.Parameter, 0, len(in))
	seen := map[string]bool{}
	for _, p := range in {
		if p.Name == "" {
			continue
		}
		name := sanitize(p.Name)
		in := strings.ToLower(sanitize(p.In))
		// Path parameters are always required, whatever the document claims.
		required := p.Required || in == "path"
		out = append(out, model.Parameter{Name: name, In: in, Required: required, Schema: p.Schema})
		if in == "path" {
			seen[name] = true
		}
	}
	for _, name := range pathTemplateParams(pathTemplate) {
		if !seen[name] {
			out = append(out, model.Parameter{Name: name, In: "path", Required: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].In != out[j].In {
			return out[i].In < out[j].In
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// pathTemplateParams extracts {name} placeholders from a path template.
func pathTemplateParams(path string) []string {
	var out []string
	for {
		open := strings.IndexByte(path, '{')
		if open < 0 {
			return out
		}
		close := strings.IndexByte(path[open:], '}')
		if close < 0 {
			return out
		}
		name := path[open+1 : open+close]
		if name != "" {
			out = append(out, sanitize(name))
		}
		path = path[open+close+1:]
	}
}

// resolveBase picks the base URL, preferring the target origin the operator
// supplied over a server entry the document controls.
func resolveBase(servers any, baseURL string, res *Result) string {
	list, _ := servers.([]any)
	if len(list) == 0 {
		return strings.TrimRight(baseURL, "/")
	}
	first, _ := list[0].(map[string]any)
	raw := strings.TrimSpace(str(first["url"]))
	if raw == "" || raw == "/" {
		return strings.TrimRight(baseURL, "/")
	}
	u, err := url.Parse(raw)
	if err != nil {
		res.Warnings = append(res.Warnings, "servers[0].url is not a valid URL; using the target base URL")
		return strings.TrimRight(baseURL, "/")
	}
	if !u.IsAbs() {
		// A relative server is a path prefix on the target origin.
		return strings.TrimRight(baseURL, "/") + "/" + strings.Trim(u.Path, "/")
	}
	// An absolute server URL comes from an untrusted document, and the URL the
	// operator gave is the authorization: the document contributes its path,
	// never the host. A specification written for localhost, or for the
	// production host, still describes the target the operator named.
	target, err := url.Parse(baseURL)
	if err != nil || !target.IsAbs() {
		return strings.TrimRight(baseURL, "/")
	}
	if !sameOrigin(u, target) {
		// The document's host is not echoed: it is untrusted text.
		res.Warnings = append(res.Warnings, fmt.Sprintf(
			"servers[0].url names another origin; operations are sent to the target %s://%s, keeping only its path",
			target.Scheme, target.Host))
	}
	// A target given with a path is mounted there, as it is for a relative
	// server. A server path that already carries the mount is not prefixed
	// twice.
	mount := strings.TrimRight(target.Path, "/")
	path := strings.TrimRight(u.Path, "/")
	if mount != "" && path != mount && !strings.HasPrefix(path, mount+"/") {
		path = mount + path
	}
	return strings.TrimRight((&url.URL{Scheme: target.Scheme, Host: target.Host, Path: path}).String(), "/")
}

// sameOrigin compares scheme, host and effective port, so that an explicit
// default port or a difference in case is not reported as a different host.
func sameOrigin(a, b *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		switch strings.ToLower(u.Scheme) {
		case "https":
			return "443"
		case "http":
			return "80"
		}
		return ""
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) &&
		port(a) == port(b)
}

// gradeFidelity assesses how much information the declared security carries.
// Grade assesses how much information a set of operations' declared security
// carries.
//
// It is exported because the surface can change after parsing: framework
// adapters may give operations an expectation the specification did not carry,
// and a fidelity grade describing the pre-merge surface would misdescribe the
// oracle the run actually used.
func Grade(ops []model.Operation) Fidelity { return gradeFidelity(ops) }

func gradeFidelity(ops []model.Operation) Fidelity {
	f := Fidelity{Total: len(ops), Provenance: model.ProvenanceDeclared}
	for _, op := range ops {
		switch {
		case op.Security == nil:
			f.Silent++
		case op.DeclaresAuthRequired():
			f.Protected++
		default:
			f.Public++
		}
	}
	switch {
	case f.Total == 0:
		f.Level = FidelitySilent
		f.Provenance = model.ProvenanceInferred
		f.Detail = "the document declares no operations"
	case f.Protected == 0:
		f.Level = FidelitySilent
		f.Provenance = model.ProvenanceInferred
		f.Detail = "no operation declares an authentication requirement, so the document " +
			"provides no authorization oracle"
	case f.Protected == f.Total:
		f.Level = FidelityUniform
		f.Provenance = model.ProvenanceInferred
		f.Detail = "every operation carries the same authentication requirement, which is " +
			"typical of a generator that stamps one requirement on all routes; the " +
			"declaration therefore says little about any individual operation"
	default:
		f.Level = FidelityUsable
		f.Detail = fmt.Sprintf("the document discriminates: %d protected, %d public, %d unstated",
			f.Protected, f.Public, f.Silent)
	}
	return f
}

// sanitize removes control characters from target-controlled text, so that a
// hostile document cannot rewrite an operator's terminal or corrupt a report.
func sanitize(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == ' ':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			// Dropped: C0 controls and DEL, including ANSI escape introducers.
		case r >= 0x80 && r <= 0x9f:
			// Dropped: C1 controls.
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	const maxLen = 512
	if len(out) > maxLen {
		return out[:maxLen] + "…"
	}
	return out
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := in[:0]
	var last string
	for i, s := range in {
		if i == 0 || s != last {
			out = append(out, s)
		}
		last = s
	}
	return out
}

// WellKnownPaths are the usual locations of a specification on a target's own
// origin. They are probed only with the operator's consent, and only on the
// target host.
func WellKnownPaths() []string {
	return []string{
		"/openapi.json",
		"/openapi.yaml",
		"/swagger.json",
		"/api-docs",
		"/api/docs-json",
		"/api/docs/json",
		"/v3/api-docs",
		"/docs/api.json",
		"/api/openapi.json",
	}
}

// SourceAt builds a Source for a document obtained now.
func SourceAt(kind model.SourceKind, ref string, now time.Time) model.Source {
	return model.Source{Kind: kind, Ref: ref, ObservedAt: now}
}
