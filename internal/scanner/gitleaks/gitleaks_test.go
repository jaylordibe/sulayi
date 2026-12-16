package gitleaks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// Gitleaks' JSON report. Even with --redact, Secret and Match are present; they
// must never be imported.
const sample = `[{"RuleID":"aws-access-token","Description":"AWS access key","File":"/src/config/app.env",
 "StartLine":4,"Commit":"0123456789abcdef0123","Secret":"AKIAREALVALUE123","Match":"key=AKIAREALVALUE123",
 "Line":"key=AKIAREALVALUE123","Author":"someone","Email":"someone@example.org"}]`

func TestNoMatchedValueOrAuthorIsImported(t *testing.T) {
	n, err := Engine{}.Normalize([]byte(sample), scanner.Workspace{}, scanner.Provenance{RuleSource: "built-in rules"}, scanner.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Observations) != 1 {
		t.Fatalf("observations = %d", len(n.Observations))
	}
	whole, _ := json.Marshal(n.Observations)
	for _, leaked := range []string{"AKIAREAL", "someone", "example.org"} {
		if strings.Contains(string(whole), leaked) {
			t.Errorf("%q was imported: %s", leaked, whole)
		}
	}
	if got := n.Observations[0].Location; got != "config/app.env:4 in commit 0123456789ab" {
		t.Errorf("location = %q", got)
	}
}

func TestAnEmptyReportIsCleanAndNoReportIsAFailure(t *testing.T) {
	n, err := Engine{}.Normalize([]byte("[]"), scanner.Workspace{}, scanner.Provenance{}, scanner.Settings{})
	if err != nil || len(n.Observations) != 0 || len(n.Covered) != 1 {
		t.Errorf("an empty report: %+v %v", n, err)
	}
	for _, body := range []string{"", "{not json"} {
		if _, err := (Engine{}).Normalize([]byte(body), scanner.Workspace{}, scanner.Provenance{}, scanner.Settings{}); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

// A checkout with history is scanned as history; the values are redacted by
// Gitleaks itself as well, and the checkout is read-only.
func TestInvocation(t *testing.T) {
	root := t.TempDir()
	plain, err := Engine{}.Invocation(scanner.Target{SourceRoot: root}, scanner.Settings{}, engines.Resolved{}, scanner.Workspace{})
	if err != nil {
		t.Fatal(err)
	}
	if plain.Run.Args[0] != "dir" || !slices.Contains(plain.Run.Args, "--redact") {
		t.Errorf("args = %v", plain.Run.Args)
	}
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	hist, err := Engine{}.Invocation(scanner.Target{SourceRoot: root}, scanner.Settings{}, engines.Resolved{}, scanner.Workspace{})
	if err != nil {
		t.Fatal(err)
	}
	if hist.Run.Args[0] != "git" {
		t.Errorf("a git checkout was not scanned as history: %v", hist.Run.Args)
	}
	if !hist.Run.ReadOnlyRoot || !hist.Run.Mounts[0].ReadOnly {
		t.Error("the container can write")
	}
}

// The checkout can change Gitleaks' rules and can be a shallow clone; the
// provenance must say both, because either narrows what was looked for.
func TestProvenanceNamesCheckoutRulesAndShallowHistory(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{".git", ".git/shallow", ".gitleaks.toml"} {
		var err error
		if p == ".git" {
			err = os.Mkdir(filepath.Join(root, p), 0o700)
		} else {
			err = os.WriteFile(filepath.Join(root, p), []byte("x"), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	inv, err := Engine{}.Invocation(scanner.Target{SourceRoot: root}, scanner.Settings{}, engines.Resolved{}, scanner.Workspace{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".gitleaks.toml", "shallow clone"} {
		if !strings.Contains(inv.Provenance.RuleSource, want) {
			t.Errorf("provenance %q does not mention %s", inv.Provenance.RuleSource, want)
		}
	}
}
