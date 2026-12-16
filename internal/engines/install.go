package engines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
)

// StateSchema is the version string of the local installation state.
const StateSchema = "sulayi.engines.state/v1"

// Database is an installed OCI database.
type Database struct {
	// Digest is the manifest digest fetched.
	Digest string `json:"digest"`
	// Fetched is when it was fetched.
	Fetched time.Time `json:"fetched"`
}

// State is what this machine has selected and installed. Images themselves
// live in the container runtime; artefacts and corpora live under the cache
// directory beside this file.
type State struct {
	Schema    string              `json:"schema"`
	Selected  map[string]string   `json:"selected,omitempty"`
	Databases map[string]Database `json:"databases,omitempty"`
}

// Home is the directory engines are installed under.
type Home struct {
	Dir string
}

// DefaultHome is $SULAYI_ENGINES_DIR, or sulayi/engines in the user cache
// directory.
//
// What is installed there decides what runs, so a directory another user can
// write to, or that belongs to someone else, is refused.
func DefaultHome() (Home, error) {
	var dir string
	if d := os.Getenv("SULAYI_ENGINES_DIR"); d != "" {
		abs, err := filepath.Abs(d)
		if err != nil {
			return Home{}, err
		}
		dir = abs
	} else {
		base, err := os.UserCacheDir()
		if err != nil {
			return Home{}, fmt.Errorf("no cache directory for engines: %w", err)
		}
		dir = filepath.Join(base, "sulayi", "engines")
	}
	if err := checkPrivate(dir); err != nil {
		return Home{}, err
	}
	return Home{Dir: dir}, nil
}

// checkPrivate refuses an existing directory that others can write to or that
// another user owns. A missing one is created owner-only when first needed.
func checkPrivate(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("the engines directory %s is not a directory", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("the engines directory %s can be written by other users; what is installed "+
			"there decides what runs, so it must be private (chmod 700)", dir)
	}
	if !ownedByCurrentUser(info) {
		return fmt.Errorf("the engines directory %s belongs to another user", dir)
	}
	return nil
}

func (h Home) statePath() string { return filepath.Join(h.Dir, "state.json") }

// updateState applies change to the state under an exclusive lock, so two
// sulayi processes installing at once cannot drop each other's entries.
func (h Home) updateState(change func(*State)) error {
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	unlock, err := lockFile(filepath.Join(h.Dir, ".state.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	st, err := h.LoadState()
	if err != nil {
		return err
	}
	change(&st)
	return h.saveState(st)
}

// LoadState reads the state; a missing file is an empty state.
func (h Home) LoadState() (State, error) {
	s := State{Schema: StateSchema}
	raw, err := os.ReadFile(h.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("%s is not readable: %w", h.statePath(), err)
	}
	if s.Schema != StateSchema {
		return s, fmt.Errorf("%s has schema %q, want %q", h.statePath(), s.Schema, StateSchema)
	}
	// Every value here becomes part of a path or a mount; nothing that is not
	// the shape Sulayi writes is used.
	for id, v := range s.Selected {
		if !idPattern.MatchString(id) || !versionPattern.MatchString(v) {
			return s, fmt.Errorf("%s selects %q for %q, which is not a version Sulayi writes", h.statePath(), v, id)
		}
	}
	for id, db := range s.Databases {
		hex, ok := strings.CutPrefix(db.Digest, "sha256:")
		if !idPattern.MatchString(id) || !ok || !sha256Pattern.MatchString(hex) {
			return s, fmt.Errorf("%s records database %q with digest %q, which is not a digest", h.statePath(), id, db.Digest)
		}
	}
	return s, nil
}

func (h Home) saveState(s State) error {
	s.Schema = StateSchema
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(h.Dir, ".state-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), h.statePath())
}

// ArtifactPath is where an engine version's artefact for a platform lives.
func (h Home) ArtifactPath(engine, version, platform, url string) string {
	return filepath.Join(h.Dir, "artifacts", engine, version, strings.ReplaceAll(platform, "/", "_"), path.Base(url))
}

// ArchivePath is where an archive corpus version lives.
func (h Home) ArchivePath(corpus, version string) string {
	return filepath.Join(h.Dir, "corpora", corpus, version+".tar.gz")
}

// DatabaseDir is where an OCI database with a digest is unpacked.
func (h Home) DatabaseDir(corpus, digest string) string {
	return filepath.Join(h.Dir, "corpora", corpus, strings.TrimPrefix(digest, "sha256:"))
}

// Resolved is an engine ready to run: everything the adapter mounts has been
// verified for this run.
type Resolved struct {
	Engine  Engine
	Version Version
	// Ref is the digest-pinned image.
	Ref string
	// Artifact is the verified artefact for the runtime's platform, if the
	// engine has one.
	Artifact string
	// CorpusVersion and CorpusArchive describe a verified archive corpus.
	CorpusVersion string
	CorpusArchive string
	// DatabaseDir and Database describe an installed OCI database.
	DatabaseDir string
	Database    Database
}

// Provenance describes what will run, for reports.
func (r Resolved) Provenance() string {
	s := fmt.Sprintf("%s %s (%s)", r.Engine.Title, r.Version.Version, r.Ref)
	if r.CorpusVersion != "" {
		s += fmt.Sprintf(", %s %s (sha256-verified archive)", r.Engine.Corpus, r.CorpusVersion)
	}
	if r.Database.Digest != "" {
		s += fmt.Sprintf(", %s %s fetched %s", r.Engine.Corpus, r.Database.Digest,
			r.Database.Fetched.UTC().Format(time.RFC3339))
	}
	return s
}

// ErrNotInstalled marks an engine whose approved version is not installed.
var ErrNotInstalled = errors.New("not installed")

// Resolve finds the selected version of an engine and verifies everything it
// needs is installed and intact. It downloads and pulls nothing.
func Resolve(ctx context.Context, rt *container.Runtime, reg Registry, h Home, id string) (Resolved, error) {
	e, ok := reg.Engine(id)
	if !ok {
		return Resolved{}, fmt.Errorf("%s is not in the engine registry", id)
	}
	st, err := h.LoadState()
	if err != nil {
		return Resolved{}, err
	}
	v, ok := e.Version(st.Selected[id])
	if !ok {
		return Resolved{}, fmt.Errorf("the selected version %s of %s is no longer approved; run sulayi engines update",
			st.Selected[id], e.Title)
	}
	r := Resolved{Engine: e, Version: v, Ref: e.Ref(v)}
	present, err := rt.ImagePresent(ctx, r.Ref)
	if err != nil {
		return r, err
	}
	if !present {
		return r, fmt.Errorf("%s %s is %w: run sulayi engines install %s@%s", e.Title, v.Version, ErrNotInstalled, id, v.Version)
	}
	if len(v.Artifacts) > 0 {
		a, ok := v.Artifacts[rt.Platform]
		if !ok {
			return r, fmt.Errorf("%s %s has no approved build for %s", e.Title, v.Version, rt.Platform)
		}
		p := h.ArtifactPath(id, v.Version, rt.Platform, a.URL)
		if err := VerifyFile(p, a.SHA256); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return r, fmt.Errorf("%s %s is %w: run sulayi engines install %s@%s", e.Title, v.Version, ErrNotInstalled, id, v.Version)
			}
			return r, err
		}
		r.Artifact = p
	}
	if e.Corpus != "" {
		c, _ := reg.Corpus(e.Corpus)
		switch c.Kind {
		case CorpusArchive:
			cv, _ := c.Version("")
			p := h.ArchivePath(c.ID, cv.Version)
			if err := VerifyFile(p, cv.SHA256); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return r, fmt.Errorf("%s %s is %w: run sulayi engines install %s@%s", c.Title, cv.Version, ErrNotInstalled, id, v.Version)
				}
				return r, err
			}
			r.CorpusVersion, r.CorpusArchive = cv.Version, p
		case CorpusOCI:
			db, ok := st.Databases[c.ID]
			dir := h.DatabaseDir(c.ID, db.Digest)
			if !ok {
				return r, fmt.Errorf("the %s is %w: run sulayi engines install %s", c.Title, ErrNotInstalled, id)
			}
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				return r, fmt.Errorf("the %s recorded as installed is missing from %s; run sulayi engines update %s",
					c.Title, dir, id)
			}
			r.DatabaseDir, r.Database = dir, db
		}
	}
	return r, nil
}

// Progress receives one line per step of an installation.
type Progress func(format string, args ...any)

// Install makes an approved version of an engine available: pulls its image by
// digest, downloads its artefact for the runtime's platform and its corpus,
// verifies each, and selects the version. version empty means the default.
func Install(ctx context.Context, rt *container.Runtime, reg Registry, h Home, f *Fetcher,
	id, version string, say Progress) error {
	e, ok := reg.Engine(id)
	if !ok {
		return fmt.Errorf("%s is not in the engine registry; sulayi engines list shows what is", id)
	}
	v, ok := e.Version(version)
	if !ok {
		return fmt.Errorf("%s %s is not an approved version; approved: %s", e.Title, version, strings.Join(versions(e), ", "))
	}
	ref := e.Ref(v)
	present, err := rt.ImagePresent(ctx, ref)
	if err != nil {
		return err
	}
	if present {
		say("%s %s: image already present (%s)", e.Title, v.Version, ref)
	} else {
		say("%s %s: pulling %s", e.Title, v.Version, ref)
		if err := rt.Pull(ctx, ref); err != nil {
			return err
		}
	}
	if len(v.Artifacts) > 0 {
		a, ok := v.Artifacts[rt.Platform]
		if !ok {
			return fmt.Errorf("%s %s has no approved build for %s", e.Title, v.Version, rt.Platform)
		}
		p := h.ArtifactPath(id, v.Version, rt.Platform, a.URL)
		if VerifyFile(p, a.SHA256) == nil {
			say("%s %s: %s already verified", e.Title, v.Version, path.Base(a.URL))
		} else {
			say("%s %s: downloading %s", e.Title, v.Version, a.URL)
			if err := f.Download(ctx, a.URL, a.SHA256, p, MaxArtifactBytes, 0o755); err != nil {
				return err
			}
			say("%s %s: sha256 %s verified", e.Title, v.Version, a.SHA256)
		}
	}
	if e.Corpus != "" {
		if err := installCorpus(ctx, reg, h, f, e.Corpus, false, say); err != nil {
			return err
		}
	}
	return h.updateState(func(st *State) {
		if st.Selected == nil {
			st.Selected = map[string]string{}
		}
		st.Selected[id] = v.Version
	})
}

// installCorpus installs a corpus. For an OCI database refresh fetches the
// current one even when one is installed.
func installCorpus(ctx context.Context, reg Registry, h Home, f *Fetcher, id string, refresh bool, say Progress) error {
	c, ok := reg.Corpus(id)
	if !ok {
		return fmt.Errorf("corpus %s is not in the registry", id)
	}
	switch c.Kind {
	case CorpusArchive:
		cv, _ := c.Version("")
		p := h.ArchivePath(c.ID, cv.Version)
		if VerifyFile(p, cv.SHA256) == nil {
			say("%s %s: already verified", c.Title, cv.Version)
			return nil
		}
		say("%s %s: downloading %s", c.Title, cv.Version, cv.URL)
		if err := f.Download(ctx, cv.URL, cv.SHA256, p, MaxArchiveBytes, 0o600); err != nil {
			return err
		}
		say("%s %s: sha256 %s verified", c.Title, cv.Version, cv.SHA256)
		return nil
	case CorpusOCI:
		st, err := h.LoadState()
		if err != nil {
			return err
		}
		if db, ok := st.Databases[c.ID]; ok && !refresh {
			say("%s: %s installed, fetched %s (sulayi engines update refreshes it)", c.Title, db.Digest,
				db.Fetched.UTC().Format(time.RFC3339))
			return nil
		}
		say("%s: fetching %s", c.Title, c.Source)
		// Staged beside its destination, so the final step is a rename and an
		// interrupted fetch never leaves a half-unpacked database in use. The
		// staging directory becomes the trivy cache directory: db/ inside it.
		if err := os.MkdirAll(h.Dir, 0o700); err != nil {
			return err
		}
		staging, err := os.MkdirTemp(h.Dir, ".db-*")
		if err != nil {
			return err
		}
		// MkdirTemp makes it owner-only; it becomes the mounted cache
		// directory, which the engine's uid must be able to enter.
		if err := os.Chmod(staging, 0o755); err != nil {
			return err
		}
		defer func() { _ = os.RemoveAll(staging) }()
		archive := filepath.Join(staging, "layer.tar.gz")
		digest, err := f.FetchOCILayer(ctx, c.Source, c.MediaType, archive, MaxDatabaseBytes)
		if err != nil {
			return err
		}
		dir := h.DatabaseDir(c.ID, digest)
		old := st.Databases[c.ID]
		if old.Digest == digest {
			if info, err := os.Stat(dir); err == nil && info.IsDir() {
				say("%s: %s is already the current database", c.Title, digest)
				return nil
			}
		}
		// Unpacked before anything installed is touched: a failure here
		// leaves the installed database, and the state naming it, as they were.
		unpacked := filepath.Join(staging, "db")
		if err := ExtractTarGz(archive, unpacked, 0, 8<<30, 64); err != nil {
			return err
		}
		if err := os.Remove(archive); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
			return err
		}
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		if err := os.Rename(staging, dir); err != nil {
			return err
		}
		if err := h.updateState(func(st *State) {
			if st.Databases == nil {
				st.Databases = map[string]Database{}
			}
			st.Databases[c.ID] = Database{Digest: digest, Fetched: time.Now().UTC()}
		}); err != nil {
			return err
		}
		if old.Digest != "" && old.Digest != digest {
			_ = os.RemoveAll(h.DatabaseDir(c.ID, old.Digest))
		}
		say("%s: %s verified and installed", c.Title, digest)
		return nil
	}
	return fmt.Errorf("corpus %s has unknown kind %s", id, c.Kind)
}

// Update installs the default approved version of each named engine (all
// installed ones when ids is empty) and refreshes their databases.
func Update(ctx context.Context, rt *container.Runtime, reg Registry, h Home, f *Fetcher, ids []string, say Progress) error {
	st, err := h.LoadState()
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		for id := range st.Selected {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if len(ids) == 0 {
			say("no engine is installed; sulayi engines install <id> installs one")
			return nil
		}
	}
	for _, id := range ids {
		if strings.Contains(id, "@") {
			return fmt.Errorf("update moves to the newest approved version; to choose one, use sulayi engines install %s", id)
		}
		e, ok := reg.Engine(id)
		if !ok {
			return fmt.Errorf("%s is not in the engine registry", id)
		}
		_, hadDatabase := st.Databases[e.Corpus]
		if err := Install(ctx, rt, reg, h, f, id, "", say); err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		// A database Install just fetched for the first time is current.
		if c, ok := reg.Corpus(e.Corpus); ok && c.Kind == CorpusOCI && hadDatabase {
			if err := installCorpus(ctx, reg, h, f, c.ID, true, say); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
		}
	}
	return nil
}

// Use selects another approved, installed version of an engine: the rollback.
func Use(ctx context.Context, rt *container.Runtime, reg Registry, h Home, id, version string) error {
	e, ok := reg.Engine(id)
	if !ok {
		return fmt.Errorf("%s is not in the engine registry", id)
	}
	v, ok := e.Version(version)
	if !ok || version == "" {
		return fmt.Errorf("%s %s is not an approved version; approved: %s", e.Title, version, strings.Join(versions(e), ", "))
	}
	var previous string
	if err := h.updateState(func(st *State) {
		if st.Selected == nil {
			st.Selected = map[string]string{}
		}
		previous = st.Selected[id]
		st.Selected[id] = v.Version
	}); err != nil {
		return err
	}
	// Selected only if everything it needs is installed and verifies, exactly
	// as a run would check it; otherwise the previous selection stands.
	if _, err := Resolve(ctx, rt, reg, h, id); err != nil {
		_ = h.updateState(func(st *State) {
			if previous == "" {
				delete(st.Selected, id)
			} else {
				st.Selected[id] = previous
			}
		})
		return fmt.Errorf("%s %s cannot be selected: %w; run sulayi engines install %s@%s",
			e.Title, v.Version, err, id, v.Version)
	}
	return nil
}

func versions(e Engine) []string {
	out := make([]string, 0, len(e.Versions))
	for _, v := range e.Versions {
		out = append(out, v.Version)
	}
	return out
}
