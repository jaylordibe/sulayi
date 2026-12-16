package cli

import (
	"bytes"
	"fmt"
	"io"

	"github.com/jaylordibe/sulayi/internal/config"
	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/report"
	"github.com/jaylordibe/sulayi/internal/store"
)

// persistAndSummarize writes the run artefacts and chooses the exit code.
func persistAndSummarize(res engine.Result, run *store.Run, pol config.Policy, stdout, stderr io.Writer) error {
	if err := persistArtifacts(res, run, stdout, stderr); err != nil {
		return err
	}
	return exitFor(res, pol, stderr)
}

// persistArtifacts writes the report and SARIF and prints the summary.
func persistArtifacts(res engine.Result, run *store.Run, stdout, stderr io.Writer) error {
	// resolveVersion, not the raw linked variable: a binary from
	// `go install ...@v0.1.0` never sees the Makefile, so the linked value stays
	// at its development default. Every report it wrote would then claim to have
	// been produced by "0.0.0-dev", which is the one field a consumer has for
	// working out what produced an artefact.
	doc := report.Build(res, resolveVersion())

	if err := run.WriteJSON("report.json", doc); err != nil {
		return fail(ExitInternal, "%v", err)
	}
	if err := writeSARIF(run, doc); err != nil {
		return fail(ExitInternal, "%v", err)
	}
	for name, render := range map[string]func(io.Writer, report.Document) error{
		"report.md": report.WriteMarkdown, "report.html": report.WriteHTML,
	} {
		var buf bytes.Buffer
		if err := render(&buf, doc); err != nil {
			return fail(ExitInternal, "%v", err)
		}
		if err := run.WriteFile(name, buf.Bytes()); err != nil {
			return fail(ExitInternal, "%v", err)
		}
	}

	fmt.Fprintln(stdout, report.Summary(doc))
	fmt.Fprintf(stdout, "  report:   %s\n", run.Path("report.json"))
	fmt.Fprintf(stdout, "  sarif:    %s\n", run.Path("report.sarif"))
	fmt.Fprintf(stdout, "  html:     %s\n", run.Path("report.html"))
	if res.BaselineRunID != "" {
		var known int
		for _, f := range res.Findings {
			if f.InBaseline {
				known++
			}
		}
		fmt.Fprintf(stdout, "  baseline: run %s; %d of %d finding(s) already reported there\n",
			res.BaselineRunID, known, len(res.Findings))
	}

	// Incomplete cleanup is repeated on stderr: it is the part of this run that
	// may need somebody to act on the target, and stderr is what survives a
	// redirected stdout.
	if n := len(res.CleanupIncomplete); n > 0 {
		fmt.Fprintf(stderr, "\nsulayi: CLEANUP INCOMPLETE: %d fixture(s) may still be modified; "+
			"see the summary above and cleanupIncomplete in the report.\n", n)
	}

	return nil
}

// exitFor chooses an assessment's exit code.
func exitFor(res engine.Result, pol config.Policy, stderr io.Writer) error {
	// An assessment that executed nothing establishes nothing, and must not
	// return the same code as one that ran cleanly.
	if res.ExecutedCount() == 0 && res.StoppedEarly == "" {
		fmt.Fprintln(stderr,
			"\nsulayi: no checks executed. This run establishes nothing about the target.\n"+
				"       See the coverage ledger in the report for why each item did not run.")
		return &exitError{code: ExitNothingExecuted}
	}

	if reasons := policyFailures(res, pol); len(reasons) > 0 {
		fmt.Fprintln(stderr, "\nsulayi: policy threshold exceeded:")
		for _, r := range reasons {
			fmt.Fprintf(stderr, "  - %s\n", r)
		}
		return &exitError{code: ExitFindings}
	}

	// A run that stopped early did not complete, whatever it found before it
	// stopped, and must not exit as though it had.
	if res.StoppedEarly != "" {
		fmt.Fprintf(stderr, "\nsulayi: stopped early: %s. The report covers only what ran.\n",
			res.StoppedEarly)
		return &exitError{code: ExitAborted}
	}
	return nil
}

// policyFailures lists the findings that breach the configured thresholds.
//
// Suspected findings count by default. The only shipped check cannot reach
// "confirmed" without credentials, so gating solely on confirmed findings would
// exit zero on a real authentication bypass — a silent pass is the worst
// possible default for a security gate.
func policyFailures(res engine.Result, pol config.Policy) []string {
	var out []string
	for _, f := range res.Findings {
		var threshold string
		if f.InBaseline {
			continue
		}
		switch f.State {
		case model.StateConfirmed:
			threshold = pol.FailOnConfirmed
		case model.StateSuspected:
			threshold = pol.FailOnSuspected
		default:
			continue
		}
		if threshold == "" {
			continue
		}
		if f.Severity.AtLeast(model.Severity(threshold)) {
			out = append(out, fmt.Sprintf("%s %s finding: %s (%s)",
				f.State, f.Severity, f.Title, f.OperationID))
		}
	}
	return out
}

func writeSARIF(run *store.Run, doc report.Document) error {
	var buf sarifBuffer
	if err := report.WriteSARIF(&buf, doc); err != nil {
		return err
	}
	return run.WriteFile("report.sarif", buf.Bytes())
}

// sarifBuffer is a tiny writer so SARIF can be rendered before it is stored
// atomically.
type sarifBuffer struct{ b []byte }

func (s *sarifBuffer) Write(p []byte) (int, error) {
	s.b = append(s.b, p...)
	return len(p), nil
}

func (s *sarifBuffer) Bytes() []byte { return s.b }
