package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
	"github.com/jaylordibe/sulayi/internal/report"
	"github.com/jaylordibe/sulayi/internal/scope"
)

// maxBaselineBytes bounds the baseline report read.
const maxBaselineBytes = 64 << 20

// runIDShape is the shape of a run id Sulayi writes; anything else in a
// baseline is refused rather than printed.
var runIDShape = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)

// accepted is what an earlier run accepted about one finding.
type accepted struct {
	state    model.FindingState
	severity model.Severity
}

// baselineSet is what an earlier, accepted run reported, and where.
type baselineSet struct {
	runID  string
	target string
	ids    map[string]accepted
}

// loadBaseline reads a report.json. Empty path: no baseline.
func loadBaseline(path string) (*baselineSet, error) {
	if path == "" {
		return nil, nil
	}
	data, err := readBounded(path, maxBaselineBytes)
	if err != nil {
		return nil, fmt.Errorf("cannot read the baseline %s: %v", path, err)
	}
	var doc struct {
		SchemaVersion string `json:"schemaVersion"`
		Run           struct {
			ID     string `json:"id"`
			Target string `json:"target"`
		} `json:"run"`
		Findings []struct {
			ID       string `json:"id"`
			State    string `json:"state"`
			Severity string `json:"severity"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || !strings.HasPrefix(doc.SchemaVersion, "sulayi.report/") {
		return nil, fmt.Errorf("the baseline %s is not a Sulayi report.json", path)
	}
	// A finding's id is stable from one report version to the next only where
	// the id scheme did not change, which the version says.
	if doc.SchemaVersion != report.SchemaVersion && doc.SchemaVersion != report.AlphaSchemaVersion {
		return nil, fmt.Errorf("the baseline %s is a %s report and this run writes %s; finding ids are "+
			"compared only between reports of the same version", path, doc.SchemaVersion, report.SchemaVersion)
	}
	if !runIDShape.MatchString(doc.Run.ID) {
		return nil, fmt.Errorf("the baseline %s has no run id Sulayi wrote", path)
	}
	b := &baselineSet{runID: doc.Run.ID, target: doc.Run.Target, ids: map[string]accepted{}}
	for _, f := range doc.Findings {
		b.ids[f.ID] = accepted{state: model.FindingState(f.State), severity: model.Severity(f.Severity)}
	}
	return b, nil
}

// forTarget refuses a baseline from another application. Finding ids name a
// check and an operation, not an origin, so a baseline accepted for one
// target would excuse the same routes on any other.
func (b *baselineSet) forTarget(target string) error {
	if b == nil {
		return nil
	}
	want, werr := scope.ParseOrigin(target)
	got, gerr := scope.ParseOrigin(b.target)
	if werr != nil || gerr != nil || want != got {
		return fmt.Errorf("the baseline is a run against %s, and this run's target is %s; a baseline is "+
			"compared only with runs against the same origin", proc.Sanitize(b.target, 200), target)
	}
	return nil
}

// apply marks the findings the baseline already accepted. A finding is
// excused only when it is no worse than it was: a suspicion accepted then is
// not a confirmation accepted now, nor a low severity a high one.
func (b *baselineSet) apply(res *engine.Result) {
	if b == nil {
		return
	}
	res.BaselineRunID = b.runID
	for i := range res.Findings {
		f := &res.Findings[i]
		was, ok := b.ids[f.ID]
		f.InBaseline = ok && stateRank(f.State) <= stateRank(was.state) &&
			(f.Severity == was.severity || was.severity.AtLeast(f.Severity))
	}
}

func stateRank(s model.FindingState) int {
	switch s {
	case model.StateConfirmed:
		return 2
	case model.StateSuspected:
		return 1
	}
	return 0
}
