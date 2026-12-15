package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D5: a path discovery found and the crawler then established as an operation
// is that operation — never also an untested, undocumented path in the same
// report.
func TestCrawledPathIsNotAlsoUndocumented(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nAllow: /reports\nAllow: /hidden-only\n"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/reports">Reports</a></body></html>`))
		case "/reports":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>reports</body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)

	run(t, "attack", srv.URL)
	matches, _ := filepath.Glob(filepath.Join(dir, ".sulayi", "runs", "*", "report.json"))
	if len(matches) != 1 {
		t.Fatalf("reports = %v", matches)
	}
	data, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Surface struct {
			Discovery struct {
				PathCandidates []struct {
					Path string `json:"path"`
				} `json:"pathCandidates"`
			} `json:"discovery"`
		} `json:"surface"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var sawHidden bool
	for _, c := range doc.Surface.Discovery.PathCandidates {
		if c.Path == "/reports" {
			t.Errorf("/reports is both a crawled operation and an undocumented path")
		}
		sawHidden = sawHidden || c.Path == "/hidden-only"
	}
	if !sawHidden {
		t.Errorf("a path only robots.txt revealed is no longer reported: %+v", doc.Surface.Discovery.PathCandidates)
	}
}

// D6: a malformed document at a guessed path costs only itself when another
// source can supply the surface. The run continues on what the crawler finds,
// and the report says the document was unusable.
func TestMalformedDocumentAtGuessedPathDoesNotAbort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","paths":{"/a":`))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/reports">Reports</a></body></html>`))
		case "/reports":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>reports</body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)

	code, _, errOut := run(t, "attack", srv.URL)
	if code == ExitAborted {
		t.Fatalf("the run aborted on a guessed document: %s", errOut)
	}
	if !strings.Contains(errOut, "warning: a document served at a well-known path could not be parsed") {
		t.Errorf("the terminal was not told: %s", errOut)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".sulayi", "runs", "*", "report.json"))
	if len(matches) != 1 {
		t.Fatalf("reports = %v", matches)
	}
	data, _ := os.ReadFile(matches[0])
	var doc struct {
		Surface struct {
			Warnings []string `json:"warnings"`
		} `json:"surface"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range doc.Surface.Warnings {
		found = found || strings.Contains(w, "could not be parsed")
	}
	if !found {
		t.Errorf("the unusable document is not reported: %v", doc.Surface.Warnings)
	}
}

// The operator's own --spec is never degraded: a malformed one still aborts.
func TestMalformedNamedSpecificationStillAborts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile("spec.json", []byte(`{"openapi":"3.0.0","paths":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run(t, "attack", srv.URL, "--spec", "spec.json"); code != ExitAborted {
		t.Fatalf("exit = %d, want %d", code, ExitAborted)
	}
}

// With no other source to fall back on, a malformed document at a guessed path
// still stops the run: there is nothing else to assess, and the operator is
// told why.
func TestMalformedGuessedDocumentWithNoOtherSourceAborts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","paths":{"/a":`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Chdir(dir)
	cfg := "apiVersion: sulayi/v1alpha1\ntarget:\n  baseURL: " + srv.URL + "\ndiscovery:\n  crawl: {enabled: false}\n"
	if err := os.WriteFile("sulayi.yaml", []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := run(t, "attack")
	if code != ExitAborted || !strings.Contains(errOut, "could not be parsed") {
		t.Fatalf("exit = %d, stderr = %s; want an abort naming the parse failure", code, errOut)
	}
}
