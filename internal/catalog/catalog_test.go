package catalog

import (
	"flag"
	"os"
	"strings"
	"testing"
)

func TestLabelsAreUniqueAndWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Classes {
		l := c.Label()
		if seen[l] {
			t.Errorf("duplicate class %q", l)
		}
		seen[l] = true
		if c.Name == "" || c.OWASP == "" || len(c.WSTG) == 0 {
			t.Errorf("%q lacks a name, an OWASP item or a WSTG test", l)
		}
		if c.ID != "" && !strings.HasPrefix(c.ID, "CWE-") {
			t.Errorf("%q: id is not a CWE", l)
		}
		if c.Partial != "" && len(c.Checks) == 0 {
			t.Errorf("%q has a partial qualifier but no check", l)
		}
	}
}

func TestNotAssessed(t *testing.T) {
	all := NotAssessed(nil)
	if len(all) != len(Classes) {
		t.Fatalf("with nothing executed, %d of %d classes listed", len(all), len(Classes))
	}
	got := strings.Join(NotAssessed(map[string]bool{"sql-injection-boolean": true, "cross-role-read": true}), "\n")
	if !strings.Contains(got, Label("CWE-89")+" — assessed only") {
		t.Errorf("a partly assessed class lost its qualifier:\n%s", got)
	}
	if !strings.Contains(got, Label("CWE-285")+"\n") {
		t.Errorf("a run-qualified class left the list:\n%s", got)
	}
}

var update = flag.Bool("update", false, "rewrite docs/coverage.md from the catalogue")

// docs/coverage.md is generated from the catalogue; a hand edit to either
// alone fails here.
func TestCoverageDocumentMatchesTheCatalogue(t *testing.T) {
	const path = "../../docs/coverage.md"
	want := Markdown()
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Error("docs/coverage.md differs from the catalogue; run go test ./internal/catalog -update")
	}
}
