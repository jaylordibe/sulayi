// Package engines is the registry of external engines Sulayi may run, and the
// explicit installation of their approved versions (ADR-0030).
//
// The registry is compiled into the binary and never fetched. It is the one
// source for which engine versions are approved, the image digest each runs
// from, the artefacts and corpora each needs with their checksums, and each
// engine's licence and upstream. It names no command: how an engine is asked a
// question is code in internal/scanner, reviewed and tested like any other.
//
// Which weakness classes an engine assesses is not here: the catalogue
// (internal/catalog) is the one source for that.
package engines

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

//go:embed registry.json
var registryJSON []byte

// Schema is the registry's version string.
const Schema = "sulayi.engines/v1"

// Network is how an engine reaches the target, if it does.
type Network string

const (
	// NetworkNone is an engine that reads local input only.
	NetworkNone Network = "none"
	// NetworkGateway is an engine that reaches the target only through
	// Sulayi's gateway.
	NetworkGateway Network = "gateway"
)

// Resources are the container limits for an engine.
type Resources struct {
	Memory string `json:"memory"`
	CPUs   string `json:"cpus"`
	PIDs   int    `json:"pids"`
}

// Artifact is a file an engine's container mounts read-only, pinned by
// checksum.
type Artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// Version is one approved engine version.
type Version struct {
	Version   string `json:"version"`
	Digest    string `json:"digest"`
	Released  string `json:"released"`
	Approved  string `json:"approved"`
	Integrity string `json:"integrity"`
	// Artifacts are keyed by container platform, e.g. linux/amd64.
	Artifacts map[string]Artifact `json:"artifacts,omitempty"`
}

// Engine is one registry entry.
type Engine struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Upstream  string    `json:"upstream"`
	License   string    `json:"license"`
	Image     string    `json:"image"`
	Network   Network   `json:"network"`
	Inputs    []string  `json:"inputs"`
	Corpus    string    `json:"corpus,omitempty"`
	Resources Resources `json:"resources"`
	// Versions are newest first; the first is the default.
	Versions []Version `json:"versions"`
}

// CorpusVersion is one approved version of an archive corpus.
type CorpusVersion struct {
	Version  string `json:"version"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Released string `json:"released"`
	Approved string `json:"approved"`
}

// Corpus kinds.
const (
	// CorpusArchive is a pinned archive with a checksum in the registry.
	CorpusArchive = "archive"
	// CorpusOCI is a database published as an OCI artefact that changes
	// continuously. It is fetched only by `sulayi engines update`, and the
	// digest fetched is recorded locally and in every report.
	CorpusOCI = "oci"
)

// Corpus is rules, templates or a database an engine runs against.
type Corpus struct {
	ID        string          `json:"id"`
	Title     string          `json:"title"`
	Upstream  string          `json:"upstream"`
	License   string          `json:"license"`
	Kind      string          `json:"kind"`
	Versions  []CorpusVersion `json:"versions,omitempty"`
	Source    string          `json:"source,omitempty"`
	MediaType string          `json:"mediaType,omitempty"`
}

// Registry is the whole registry.
type Registry struct {
	Schema  string   `json:"schema"`
	Engines []Engine `json:"engines"`
	Corpora []Corpus `json:"corpora"`
}

var (
	loadOnce sync.Once
	loaded   Registry
	loadErr  error
)

// Load returns the embedded registry, validated.
func Load() (Registry, error) {
	loadOnce.Do(func() {
		loaded, loadErr = parse(registryJSON)
	})
	return loaded, loadErr
}

// MustLoad returns the embedded registry and panics if it is invalid. A test
// keeps it valid; a broken registry must not ship.
func MustLoad() Registry {
	r, err := Load()
	if err != nil {
		panic(err)
	}
	return r
}

var (
	idPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	versionPattern  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	digestPattern   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	sha256Pattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	imagePattern    = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(\.[a-z0-9]+)+(/[a-z0-9]+([._-][a-z0-9]+)*)+$`)
	platformPattern = regexp.MustCompile(`^linux/(amd64|arm64)$`)
	datePattern     = regexp.MustCompile(`^20[0-9]{2}-[01][0-9]-[0-3][0-9]$`)
)

// downloadHosts are the only hosts an artefact or corpus may come from.
var downloadHosts = map[string]bool{"github.com": true, "ghcr.io": true}

func parse(raw []byte) (Registry, error) {
	var r Registry
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Registry{}, fmt.Errorf("engine registry: %w", err)
	}
	if problems := r.validate(); len(problems) > 0 {
		return Registry{}, fmt.Errorf("engine registry: %s", strings.Join(problems, "; "))
	}
	return r, nil
}

func (r Registry) validate() []string {
	var p []string
	if r.Schema != Schema {
		p = append(p, "schema is "+r.Schema+", want "+Schema)
	}
	corpora := map[string]Corpus{}
	for _, c := range r.Corpora {
		if !idPattern.MatchString(c.ID) || corpora[c.ID].ID != "" {
			p = append(p, "corpus id "+c.ID+" is invalid or repeated")
		}
		corpora[c.ID] = c
		if c.Title == "" || c.License == "" || !strings.HasPrefix(c.Upstream, "https://") {
			p = append(p, "corpus "+c.ID+" needs a title, a licence and an https upstream")
		}
		switch c.Kind {
		case CorpusArchive:
			if len(c.Versions) == 0 {
				p = append(p, "corpus "+c.ID+" has no approved version")
			}
			for _, v := range c.Versions {
				if !versionPattern.MatchString(v.Version) || !sha256Pattern.MatchString(v.SHA256) ||
					!allowedDownload(v.URL) || !datePattern.MatchString(v.Released) || !datePattern.MatchString(v.Approved) {
					p = append(p, "corpus "+c.ID+" version "+v.Version+" needs a version, an https URL on an "+
						"allowed host, a sha256 and dates")
				}
			}
		case CorpusOCI:
			if !strings.HasPrefix(c.Source, "ghcr.io/") || c.MediaType == "" {
				p = append(p, "corpus "+c.ID+" needs a ghcr.io source and a media type")
			}
		default:
			p = append(p, "corpus "+c.ID+" has unknown kind "+c.Kind)
		}
	}

	seen := map[string]bool{}
	for _, e := range r.Engines {
		if !idPattern.MatchString(e.ID) || seen[e.ID] {
			p = append(p, "engine id "+e.ID+" is invalid or repeated")
		}
		seen[e.ID] = true
		if e.Title == "" || e.License == "" || !strings.HasPrefix(e.Upstream, "https://") {
			p = append(p, "engine "+e.ID+" needs a title, a licence and an https upstream")
		}
		if !imagePattern.MatchString(e.Image) {
			p = append(p, "engine "+e.ID+" image "+e.Image+" must be a fully qualified repository without a tag")
		}
		if e.Network != NetworkNone && e.Network != NetworkGateway {
			p = append(p, "engine "+e.ID+" network must be none or gateway")
		}
		if len(e.Inputs) == 0 {
			p = append(p, "engine "+e.ID+" declares no input")
		}
		for _, in := range e.Inputs {
			if in != "target" && in != "source" && in != "spec" {
				p = append(p, "engine "+e.ID+" input "+in+" is unknown")
			}
		}
		if e.Corpus != "" && corpora[e.Corpus].ID == "" {
			p = append(p, "engine "+e.ID+" names unknown corpus "+e.Corpus)
		}
		if e.Resources.Memory == "" || e.Resources.CPUs == "" || e.Resources.PIDs <= 0 {
			p = append(p, "engine "+e.ID+" needs resource limits")
		}
		if len(e.Versions) == 0 {
			p = append(p, "engine "+e.ID+" has no approved version")
		}
		versions := map[string]bool{}
		for _, v := range e.Versions {
			if !versionPattern.MatchString(v.Version) || versions[v.Version] {
				p = append(p, "engine "+e.ID+" version "+v.Version+" is invalid or repeated")
			}
			versions[v.Version] = true
			if !digestPattern.MatchString(v.Digest) {
				p = append(p, "engine "+e.ID+" version "+v.Version+" is not pinned by digest")
			}
			if !datePattern.MatchString(v.Released) || !datePattern.MatchString(v.Approved) || v.Integrity == "" {
				p = append(p, "engine "+e.ID+" version "+v.Version+" needs release and approval dates and an integrity note")
			}
			for plat, a := range v.Artifacts {
				if !platformPattern.MatchString(plat) || !sha256Pattern.MatchString(a.SHA256) || !allowedDownload(a.URL) {
					p = append(p, "engine "+e.ID+" artefact "+plat+" needs a supported platform, a sha256 and an "+
						"https URL on an allowed host")
				}
			}
		}
	}
	return p
}

func allowedDownload(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && downloadHosts[u.Host] && u.User == nil && u.RawQuery == ""
}

// Engine returns the entry with an id.
func (r Registry) Engine(id string) (Engine, bool) {
	for _, e := range r.Engines {
		if e.ID == id {
			return e, true
		}
	}
	return Engine{}, false
}

// Corpus returns the corpus with an id.
func (r Registry) Corpus(id string) (Corpus, bool) {
	for _, c := range r.Corpora {
		if c.ID == id {
			return c, true
		}
	}
	return Corpus{}, false
}

// Version returns an approved version, or the default when v is empty.
func (e Engine) Version(v string) (Version, bool) {
	if v == "" {
		return e.Versions[0], true
	}
	for _, ver := range e.Versions {
		if ver.Version == v {
			return ver, true
		}
	}
	return Version{}, false
}

// Ref is the image reference a version runs from, pinned by digest, which is
// what the runtime enforces. No tag is added: for an engine that runs a
// release binary in a base image, the engine's version is not the image's.
func (e Engine) Ref(v Version) string {
	return e.Image + "@" + v.Digest
}

// Version returns an approved corpus version, or the default when v is empty.
func (c Corpus) Version(v string) (CorpusVersion, bool) {
	if len(c.Versions) == 0 {
		return CorpusVersion{}, false
	}
	if v == "" {
		return c.Versions[0], true
	}
	for _, ver := range c.Versions {
		if ver.Version == v {
			return ver, true
		}
	}
	return CorpusVersion{}, false
}
