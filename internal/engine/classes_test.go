package engine

import (
	"testing"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

func classByID(t *testing.T, rows []ClassAccount, id string) ClassAccount {
	t.Helper()
	for _, r := range rows {
		if len(r.Class) >= len(id) && r.Class[:len(id)] == id {
			return r
		}
	}
	t.Fatalf("no row for %s", id)
	return ClassAccount{}
}

// The matrix says what could assess each class and what did, and an engine
// that ran but did not complete assessed nothing.
func TestTheCapabilityMatrixSaysWhatCouldAndWhatDid(t *testing.T) {
	cve := scanner.Capability(catalog.Label("CWE-1395"))
	eng := scanner.Collection{
		Capable: map[scanner.Capability][]string{cve: {"nuclei", "trivy"}, "secrets in history": {"gitleaks"}},
		Outcomes: []scanner.Outcome{
			{Engine: "trivy", Status: scanner.StatusCompleted, Covered: []scanner.Capability{cve},
				Provenance: scanner.Provenance{Version: "0.77.0"}},
			{Engine: "nuclei", Status: scanner.StatusPartial, Covered: []scanner.Capability{cve}},
		},
	}
	rows := accountClasses([]model.CoverageEntry{
		{CheckID: "cors-credentialed-origin", Disposition: model.DispositionExecuted},
		{CheckID: "stack-trace-disclosure", Disposition: model.DispositionBlocked},
	}, eng)
	if len(rows) != len(catalog.Classes)+1 {
		t.Fatalf("%d rows for %d classes and one engine capability", len(rows), len(catalog.Classes))
	}
	if r := classByID(t, rows, "CWE-1395"); r.Status != ClassAssessed || len(r.AssessedBy) != 1 ||
		r.AssessedBy[0] != "trivy 0.77.0" || len(r.Engines) != 2 {
		t.Errorf("CWE-1395: %+v", r)
	}
	if r := classByID(t, rows, "CWE-942"); r.Status != ClassPartial {
		t.Errorf("a qualified class reads as fully assessed: %+v", r)
	}
	if r := classByID(t, rows, "CWE-209"); r.Status != ClassNotAssessed || len(r.AssessedBy) != 0 {
		t.Errorf("a blocked check assessed its class: %+v", r)
	}
	if r := classByID(t, rows, "secrets in history"); r.Status != ClassNotAssessed || r.Engines[0] != "gitleaks" {
		t.Errorf("an engine capability outside the catalogue: %+v", r)
	}
}

// Two engines at the same place for the same weakness are linked; one engine
// twice, a different weakness, or a native finding is not; and nothing else
// about either finding changes.
func TestFindingsFromTwoEnginesAboutOnePlaceAreRelated(t *testing.T) {
	ext := func(engine, loc string) *model.ExternalSource {
		return &model.ExternalSource{Engine: engine, Location: loc}
	}
	fs := []model.Finding{
		{ID: "a", CWE: []string{"CWE-79"}, External: ext("zap", "https://App.test/search/?q=1"), Severity: model.SeverityUnassessed},
		{ID: "b", CWE: []string{"cwe-79"}, External: ext("nuclei", "https://app.test/search")},
		{ID: "c", CWE: []string{"CWE-79"}, External: ext("zap", "https://app.test/search?x")},
		{ID: "d", CWE: []string{"CWE-89"}, External: ext("nuclei", "https://app.test/search")},
		{ID: "e", CWE: []string{"CWE-79"}},
	}
	relateFindings(fs)
	want := map[string][]string{"a": {"b"}, "b": {"a", "c"}, "c": {"b"}}
	for _, f := range fs {
		if got := f.Related; len(got) != len(want[f.ID]) {
			t.Errorf("%s related to %v, want %v", f.ID, got, want[f.ID])
		} else {
			for i := range got {
				if got[i] != want[f.ID][i] {
					t.Errorf("%s related to %v, want %v", f.ID, got, want[f.ID])
				}
			}
		}
	}
	if fs[0].Severity != model.SeverityUnassessed {
		t.Error("relating a finding changed its severity")
	}
}
