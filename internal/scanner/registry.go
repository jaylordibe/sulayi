package scanner

import (
	"context"
	"fmt"
	"sort"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
)

// The set of engines is fixed in code and in the embedded registry
// (internal/engines), and that is the point.
//
// Sulayi does not let an operator name an arbitrary command with
// arbitrary arguments and an arbitrary environment. That would be a shell runner
// wearing a security tool's name, and every hardening in this package — the
// argument vector, the minimal environment, the profile gate, the output
// budgets — would become something a configuration file could opt out of.
//
// Supporting a new engine is a code change with tests, not a line of YAML.

// Registered is a named engine.
type Registered struct {
	Engine Engine
	// Enabled reflects whether the operator turned it on.
	Settings Settings
}

// Collection is what every configured engine contributed.
type Collection struct {
	Outcomes []Outcome
	// Findings are the imported observations, already in the observed state.
	Findings []model.Finding
	// Coverage rows account for each engine in the ledger.
	Coverage []model.CoverageEntry
	// Covered are the capabilities actually exercised across all engines.
	Covered []Capability
	// Failures name engines that produced nothing usable.
	Failures []string
	// Limitations aggregate what the engines could not do.
	Limitations []string
	// Capable maps each capability to the engines registered for it, whether
	// or not they ran, so a report can say what would have assessed a class.
	Capable map[Capability][]string
}

// DimensionEngine is the ledger dimension for external engine work.
const DimensionEngine = "engine"

// RunAll executes every configured engine and accounts for all of them.
//
// Engines run sequentially. They are subprocesses that may each start a JVM, a
// browser or a scan of an entire application, and running them concurrently
// multiplies the load on a target somebody is running, for no benefit: nothing
// needs the results until the assessment finishes.
func RunAll(ctx context.Context, registered []Registered, t Target, opts Options) Collection {
	c := Collection{Capable: map[Capability][]string{}}
	covered := map[Capability]bool{}
	seen := map[string]bool{}

	for i, r := range registered {
		meta := r.Engine.Meta()
		for _, cap := range meta.Capabilities {
			c.Capable[cap] = append(c.Capable[cap], meta.ID)
		}
		var out Outcome
		if ctx.Err() != nil {
			out = Outcome{
				Engine: meta.ID, Status: StatusBlocked, Cause: model.CauseCancelled,
				Detail: meta.Title + " was not run: the assessment was cancelled. The weakness " +
					"classes it would have covered remain unassessed",
			}
		} else {
			o := opts
			o.gatewayEnginesAfter = mayUseGateway(registered[i+1:], t, opts.Registry)
			out = Run(ctx, r.Engine, t, r.Settings, o)
		}
		c.Outcomes = append(c.Outcomes, out)

		if out.Status == StatusSkipped || out.Status == StatusUnavailable {
			// An engine nobody enabled produced no ledger row, because the
			// ledger accounts for work that was planned and none was. It is not
			// hidden: it appears in the engine account with a skipped status,
			// and the classes it would have covered stay in classesNotAssessed,
			// which is the channel that already says what nothing looked at.
			//
			// Emitting a row here instead would add an untested entry for every
			// engine in the registry to every run, which inflates the untested
			// count with work nobody intended and makes the number mean less.
			continue
		}

		entry := model.CoverageEntry{
			Dimension: DimensionEngine, Subject: meta.ID, Detail: out.Detail,
		}
		switch out.Status {
		case StatusCompleted:
			entry.Disposition = model.DispositionExecuted
		case StatusPartial:
			// Partial work is blocked in the ledger. The intended unit was a
			// complete scan and that did not happen; the results it did produce
			// are still imported and still reported.
			entry.Disposition = model.DispositionBlocked
			entry.Cause = out.Cause
		default:
			entry.Disposition = model.DispositionBlocked
			entry.Cause = out.Cause
			c.Failures = append(c.Failures, out.Detail)
		}
		c.Coverage = append(c.Coverage, entry)

		for _, o := range out.Observations {
			f := ToFinding(o, out.Provenance, opts.RunID)
			// An engine that reports the same result twice reported it once.
			if seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			c.Findings = append(c.Findings, f)
		}
		for _, cap := range out.Covered {
			covered[cap] = true
		}
		c.Limitations = append(c.Limitations, out.Limitations...)
		if out.Stderr != "" {
			c.Limitations = append(c.Limitations,
				fmt.Sprintf("%s diagnostics: %s", meta.Title, out.Stderr))
		}
	}

	for cap := range covered {
		c.Covered = append(c.Covered, cap)
	}
	sort.Slice(c.Covered, func(i, j int) bool { return c.Covered[i] < c.Covered[j] })
	sort.Strings(c.Failures)
	sort.Strings(c.Limitations)
	sort.Slice(c.Findings, func(i, j int) bool {
		if c.Findings[i].CheckID != c.Findings[j].CheckID {
			return c.Findings[i].CheckID < c.Findings[j].CheckID
		}
		return c.Findings[i].External.Location < c.Findings[j].External.Location
	})
	return c
}

// Failed reports whether any engine produced nothing usable.
func (c Collection) Failed() bool { return len(c.Failures) > 0 }

// Statement summarises what the engines did, for the assurance section.
func (c Collection) Statement() string {
	if len(c.Outcomes) == 0 {
		return "No external scanning engine was configured, so the weakness classes they cover " +
			"were not assessed."
	}
	var completed, partial, blocked, unavailable, skipped int
	for _, o := range c.Outcomes {
		switch o.Status {
		case StatusCompleted:
			completed++
		case StatusPartial:
			partial++
		case StatusBlocked:
			blocked++
		case StatusUnavailable:
			unavailable++
		case StatusSkipped:
			skipped++
		}
	}
	s := fmt.Sprintf("%d external engine(s) completed, %d were incomplete, %d were blocked, "+
		"%d were unavailable and %d were not selected. ", completed, partial, blocked, unavailable, skipped)
	s += "Every result an external engine reported is recorded as observed and nothing more: " +
		"Sulayi does not promote another tool's alert on that tool's own confidence, " +
		"and agreement between two engines is not verification either."
	if blocked > 0 || partial > 0 {
		s += " An engine that did not complete assessed nothing, and the classes it covers remain " +
			"unassessed however few results this report contains."
	}
	return s
}

// mayUseGateway counts the engines that may reach the target through the
// gateway: enabled, target-facing, with their inputs and prerequisites met and
// permitted by the profile. Whether one is installed is not known until it is
// reached; one that is not leaves its part to the engines after it.
func mayUseGateway(rs []Registered, t Target, reg engines.Registry) int {
	n := 0
	for _, r := range rs {
		meta := r.Engine.Meta()
		entry, ok := reg.Engine(meta.ID)
		if !ok || entry.Network != engines.NetworkGateway || r.Settings.Disabled() {
			continue
		}
		if missingInput(entry, t) != "" || r.Engine.Prerequisite(t, r.Settings) != "" {
			continue
		}
		if allowed, _ := model.GateProfile(t.Profile, r.Engine.RequiredProfile(r.Settings)); !allowed {
			continue
		}
		n++
	}
	return n
}
