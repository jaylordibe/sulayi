package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/config"
	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/report"
)

func writeBaseline(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A finding the baseline already reported is kept and marked, and does not
// fail the run; a new one still does.
func TestABaselineFindingDoesNotFailTheRunAndANewOneDoes(t *testing.T) {
	b, err := loadBaseline(writeBaseline(t, `{"schemaVersion":"`+report.SchemaVersion+
		`","run":{"id":"20261201T000000Z-0000abcd","target":"http://app.test"},`+
		`"findings":[{"id":"known","state":"suspected","severity":"high"},`+
		`{"id":"worse","state":"suspected","severity":"high"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	high := func(id string) model.Finding {
		return model.Finding{ID: id, Title: id, State: model.StateSuspected, Severity: model.SeverityHigh}
	}
	worse := high("worse")
	worse.State = model.StateConfirmed
	res := engine.Result{Findings: []model.Finding{high("known"), high("new"), worse}}
	b.apply(&res)
	if res.BaselineRunID != "20261201T000000Z-0000abcd" || !res.Findings[0].InBaseline ||
		res.Findings[1].InBaseline || res.Findings[2].InBaseline {
		t.Fatalf("%+v", res)
	}
	got := policyFailures(res, config.Policy{FailOnConfirmed: "low", FailOnSuspected: "high"})
	if len(got) != 2 || !strings.Contains(strings.Join(got, " "), "new") ||
		!strings.Contains(strings.Join(got, " "), "worse") {
		t.Errorf("policy failures %v", got)
	}
	if err := b.forTarget("http://app.test/api"); err != nil {
		t.Errorf("the same origin was refused: %v", err)
	}
	if err := b.forTarget("https://other.test"); err == nil {
		t.Error("a baseline from another target was accepted")
	}
}

// A v0.4.0 report has the same finding ids as a 1.0 one, so it is a baseline.
func TestAV040ReportIsABaseline(t *testing.T) {
	if _, err := loadBaseline(writeBaseline(t, `{"schemaVersion":"`+report.AlphaSchemaVersion+
		`","run":{"id":"20261201T000000Z-0000abcd","target":"http://app.test"},"findings":[]}`)); err != nil {
		t.Fatal(err)
	}
}

// A baseline that is not a report of this version is refused rather than
// treated as empty, which would make every finding new.
func TestABaselineThatCannotBeComparedIsRefused(t *testing.T) {
	for name, body := range map[string]string{
		"not json":      "nope",
		"not a report":  `{"findings":[]}`,
		"older version": `{"schemaVersion":"sulayi.report/v1alpha1","run":{"id":"r"},"findings":[]}`,
		"odd run id":    `{"schemaVersion":"` + report.SchemaVersion + `","run":{"id":"\u001b]0;x\u0007"},"findings":[]}`,
	} {
		if _, err := loadBaseline(writeBaseline(t, body)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if b, err := loadBaseline(""); err != nil || b != nil {
		t.Error("no baseline is not an empty one")
	}
}
