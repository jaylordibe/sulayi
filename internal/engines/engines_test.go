package engines

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/container"
)

func TestTheEmbeddedRegistryIsValid(t *testing.T) {
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Engines) == 0 {
		t.Fatal("no engines")
	}
	for _, e := range r.Engines {
		for _, v := range e.Versions {
			if !container.ValidRef(e.Ref(v)) {
				t.Errorf("%s %s: %s is not a digest-pinned reference", e.ID, v.Version, e.Ref(v))
			}
		}
	}
}

func validEntry() string {
	return `{"schema":"sulayi.engines/v1","corpora":[],"engines":[{
	"id":"xx","title":"X","upstream":"https://example.org/x","license":"MIT",
	"image":"ghcr.io/x/x","network":"none","inputs":["source"],
	"resources":{"memory":"1g","cpus":"1","pids":10},
	"versions":[{"version":"1.0.0","digest":"sha256:` + strings.Repeat("a", 64) + `",
	"released":"2026-01-01","approved":"2026-01-02","integrity":"n"}]}]}`
}

func TestTheRegistryRefusesWhatCannotBeVerified(t *testing.T) {
	if _, err := parse([]byte(validEntry())); err != nil {
		t.Fatalf("valid entry refused: %v", err)
	}
	for name, mutate := range map[string]func(string) string{
		"no digest":    func(s string) string { return strings.Replace(s, `"sha256:`+strings.Repeat("a", 64)+`"`, `""`, 1) },
		"tagged image": func(s string) string { return strings.Replace(s, `ghcr.io/x/x`, `ghcr.io/x/x:latest`, 1) },
		"host network": func(s string) string { return strings.Replace(s, `"network":"none"`, `"network":"host"`, 1) },
		"unknown field": func(s string) string {
			return strings.Replace(s, `"license":"MIT"`, `"license":"MIT","command":"sh"`, 1)
		},
		"no licence": func(s string) string { return strings.Replace(s, `"license":"MIT"`, `"license":""`, 1) },
		"http artefact": func(s string) string {
			return strings.Replace(s, `"integrity":"n"`, `"integrity":"n","artifacts":{"linux/amd64":{"url":"http://github.com/a","sha256":"`+strings.Repeat("b", 64)+`"}}`, 1)
		},
		"foreign artefact": func(s string) string {
			return strings.Replace(s, `"integrity":"n"`, `"integrity":"n","artifacts":{"linux/amd64":{"url":"https://evil.example/a","sha256":"`+strings.Repeat("b", 64)+`"}}`, 1)
		},
		"wrong schema": func(s string) string { return strings.Replace(s, `sulayi.engines/v1`, `sulayi.engines/v0`, 1) },
	} {
		if _, err := parse([]byte(mutate(validEntry()))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// testFetcher serves from a local TLS server while keeping the production
// host checks: URLs name github.com and are rewritten after the check.
func testFetcher(t *testing.T, h http.Handler) *Fetcher {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	target, _ := url.Parse(srv.URL)
	f := NewFetcher()
	f.Client.Transport = srv.Client().Transport
	f.rewrite = func(u *url.URL) { u.Scheme, u.Host = target.Scheme, target.Host }
	return f
}

func TestADownloadIsKeptOnlyWhenItsChecksumMatches(t *testing.T) {
	body := []byte("engine binary")
	f := testFetcher(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	dest := filepath.Join(t.TempDir(), "bin")

	err := f.Download(context.Background(), "https://github.com/x", strings.Repeat("0", 64), dest, 1<<20, 0o755)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("mismatch accepted: %v", err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 0 {
		t.Fatalf("a mismatched download left %d file(s) behind", len(entries))
	}

	if err := f.Download(context.Background(), "https://github.com/x", sum(body), dest, 1<<20, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(dest, sum(body)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(dest, sum(body)); err == nil {
		t.Fatal("a cached file altered after installation verified")
	}

	err = f.Download(context.Background(), "https://github.com/x", sum(body), dest, 4, 0o755)
	if err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversized download accepted: %v", err)
	}
}

func TestDownloadsComeOnlyFromAllowedHosts(t *testing.T) {
	f := NewFetcher()
	for _, raw := range []string{"https://evil.example/x", "http://github.com/x", "file:///etc/passwd"} {
		if err := f.Download(context.Background(), raw, strings.Repeat("0", 64),
			filepath.Join(t.TempDir(), "x"), 10, 0o600); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	redirect := f.Client.CheckRedirect
	for _, to := range []string{"https://evil.example/x", "http://objects.githubusercontent.com/x"} {
		req, _ := http.NewRequest(http.MethodGet, to, nil)
		if redirect(req, []*http.Request{{}}) == nil {
			t.Errorf("redirect to %s accepted", to)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, "https://release-assets.githubusercontent.com/x", nil)
	if err := redirect(req, []*http.Request{{}}); err != nil {
		t.Errorf("redirect to GitHub's asset host refused: %v", err)
	}
}

type entry struct {
	name     string
	typeflag byte
	body     string
	link     string
}

func tarGz(t *testing.T, entries []entry) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Typeflag: e.typeflag, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link}
		if e.typeflag != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if e.typeflag == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestArchivesCannotWriteOutsideTheirDirectory(t *testing.T) {
	for name, entries := range map[string][]entry{
		"dot-dot":  {{name: "top/../../escape", typeflag: tar.TypeReg, body: "x"}},
		"absolute": {{name: "/top/abs", typeflag: tar.TypeReg, body: "x"}},
	} {
		dir := filepath.Join(t.TempDir(), "out")
		if err := ExtractTarGz(tarGz(t, entries), dir, 1, 1<<20, 10); err == nil {
			t.Errorf("%s: extracted", name)
		}
	}

	dir := filepath.Join(t.TempDir(), "out")
	err := ExtractTarGz(tarGz(t, []entry{
		{name: "top/", typeflag: tar.TypeDir},
		{name: "top/link", typeflag: tar.TypeSymlink, link: "/etc"},
		{name: "top/hard", typeflag: tar.TypeLink, link: "/etc/passwd"},
		{name: "top/ok.yaml", typeflag: tar.TypeReg, body: "id: x"},
	}), dir, 1, 1<<20, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, skipped := range []string{"link", "hard"} {
		if _, err := os.Lstat(filepath.Join(dir, skipped)); err == nil {
			t.Errorf("%s was extracted", skipped)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ok.yaml")); string(b) != "id: x" {
		t.Errorf("regular file not extracted")
	}

	if err := ExtractTarGz(tarGz(t, []entry{
		{name: "top/a", typeflag: tar.TypeReg, body: "1"},
		{name: "top/b", typeflag: tar.TypeReg, body: "2"},
	}), filepath.Join(t.TempDir(), "out"), 1, 1<<20, 1); err == nil {
		t.Error("file-count limit not enforced")
	}
}

func TestStateRoundTripsAndRefusesAnotherSchema(t *testing.T) {
	h := Home{Dir: t.TempDir()}
	s, err := h.LoadState()
	if err != nil || len(s.Selected) != 0 {
		t.Fatalf("empty state: %v %v", s, err)
	}
	s.Selected = map[string]string{"zap": "2.17.1"}
	if err := h.saveState(s); err != nil {
		t.Fatal(err)
	}
	got, err := h.LoadState()
	if err != nil || got.Selected["zap"] != "2.17.1" {
		t.Fatalf("round trip: %v %v", got, err)
	}
	if err := os.WriteFile(h.statePath(), []byte(`{"schema":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.LoadState(); err == nil {
		t.Fatal("another schema accepted")
	}
}

// Every value in the state becomes part of a path or a mount, so nothing that
// is not the shape Sulayi writes is used.
func TestStateValuesThatAreNotDigestsOrVersionsAreRefused(t *testing.T) {
	for _, body := range []string{
		`{"schema":"sulayi.engines.state/v1","databases":{"trivy-db":{"digest":"x"}}}`,
		`{"schema":"sulayi.engines.state/v1","databases":{"trivy-db":{"digest":"sha256:../../.."}}}`,
		`{"schema":"sulayi.engines.state/v1","selected":{"trivy":"../x"}}`,
	} {
		h := Home{Dir: t.TempDir()}
		if err := os.WriteFile(filepath.Join(h.Dir, "state.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := h.LoadState(); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

// What is installed decides what runs: a directory others can write to is refused.
func TestASharedEnginesDirectoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		// Mode bits mean nothing there (owner_other.go); a private
		// directory must still be accepted.
		t.Setenv("SULAYI_ENGINES_DIR", dir)
		if _, err := DefaultHome(); err != nil {
			t.Errorf("an engines directory was refused on Windows: %v", err)
		}
		return
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SULAYI_ENGINES_DIR", dir)
	if _, err := DefaultHome(); err == nil {
		t.Error("a world-writable engines directory was accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultHome(); err != nil {
		t.Errorf("a private directory was refused: %v", err)
	}
}

// Unpacked corpora and databases are mounted into engines that run as their
// image's own uid without capabilities, so they must be readable by it.
func TestUnpackedContentIsReadableByTheEngine(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o700})
	_ = tw.WriteHeader(&tar.Header{Name: "d/f", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	if err := os.WriteFile(archive, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "out")
	if err := ExtractTarGz(archive, out, 0, 1<<20, 10); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{out: 0o755, filepath.Join(out, "d"): 0o755, filepath.Join(out, "d", "f"): 0o644} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got&want != want {
			t.Errorf("%s mode %o, want at least %o", p, got, want)
		}
	}
}

// ociServer serves one manifest and its layer, as ghcr.io does anonymously.
func ociServer(t *testing.T, blob *[]byte) *Fetcher {
	t.Helper()
	return testFetcher(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(*blob)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		switch {
		case r.URL.Path == "/token":
			_, _ = w.Write([]byte(`{"token":"anonymous"}`))
		case strings.Contains(r.URL.Path, "/manifests/"):
			_, _ = w.Write([]byte(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[` +
				`{"mediaType":"application/vnd.aquasec.trivy.db.layer.v1.tar+gzip","digest":"` + digest + `"}]}`))
		case strings.Contains(r.URL.Path, "/blobs/"+digest):
			_, _ = w.Write(*blob)
		default:
			http.NotFound(w, r)
		}
	}))
}

// A database update that fails, or that fetches what is already installed,
// leaves the installed database and the state naming it as they were.
func TestADatabaseUpdateNeverBreaksTheInstalledOne(t *testing.T) {
	reg := MustLoad()
	h := Home{Dir: t.TempDir()}
	raw, err := os.ReadFile(tarGz(t, []entry{{name: "db/trivy.db", typeflag: tar.TypeReg, body: "db"}}))
	if err != nil {
		t.Fatal(err)
	}
	blob := raw
	f := ociServer(t, &blob)
	quiet := func(string, ...any) {}

	if err := installCorpus(context.Background(), reg, h, f, "trivy-db", true, quiet); err != nil {
		t.Fatalf("install: %v", err)
	}
	st, _ := h.LoadState()
	installed := st.Databases["trivy-db"]
	dir := h.DatabaseDir("trivy-db", installed.Digest)
	marker := filepath.Join(dir, "marker")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// The same database again: nothing is replaced.
	if err := installCorpus(context.Background(), reg, h, f, "trivy-db", true, quiet); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("refreshing to the installed database replaced it")
	}

	// A new database that cannot be unpacked: the old one stays in use.
	blob = []byte("not a gzip archive")
	if err := installCorpus(context.Background(), reg, h, f, "trivy-db", true, quiet); err == nil {
		t.Fatal("an unreadable database was installed")
	}
	after, _ := h.LoadState()
	if after.Databases["trivy-db"] != installed {
		t.Errorf("the state moved off the working database: %+v", after.Databases["trivy-db"])
	}
	if _, err := os.Stat(marker); err != nil {
		t.Error("a failed update removed the installed database")
	}
}
