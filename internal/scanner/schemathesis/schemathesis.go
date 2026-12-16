// Package schemathesis runs Schemathesis, a property-based API tester, against
// the operations an OpenAPI document declares. It reaches the target only
// through Sulayi's gateway (ADR-0030), so every request it generates passes
// Sulayi's scope, safety guard, budget and request log.
//
// What it contributes is observations, not coverage: a server error or an
// accepted invalid input is a defect worth a look, but it establishes no
// weakness class in Sulayi's catalogue, so no class is counted as assessed
// because it ran.
package schemathesis

import (
	"encoding/xml"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// Container paths.
const (
	containerWork = "/work"
	containerSpec = "/spec"
	junitFile     = "junit.xml"
)

// checks are the checks run: a server error in answer to a generated
// request, and invalid input the operation accepted. Conformance of a
// response to its schema is a documentation defect, not a security one.
var checks = []string{"not_a_server_error", "negative_data_rejection"}

// seed makes two runs against the same document generate the same requests.
const seed = "20261216"

// Engine is the Schemathesis integration.
type Engine struct{}

// New returns the Schemathesis engine.
func New() scanner.Engine { return Engine{} }

// Meta identifies the engine.
func (Engine) Meta() scanner.Meta {
	return scanner.Meta{
		ID:    "schemathesis",
		Title: "Schemathesis",
		Unlocks: "generated requests against every documented operation, reporting server errors " +
			"and accepted invalid input",
	}
}

// RequiredProfile is standard: it sends generated, sometimes malformed, input.
// Under standard only reads are generated, and the guard refuses anything
// else; state-changing operations are exercised under aggressive.
func (Engine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileStandard }

// Prerequisite: none beyond the target and the document the registry declares.
func (Engine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

// Invocation builds the container run. Schemathesis 4's command line is
// documented at schemathesis.readthedocs.io/en/stable/reference/cli/, and
// every option here was checked against the pinned image's own `run --help`.
func (Engine) Invocation(
	t scanner.Target, s scanner.Settings, _ engines.Resolved, w scanner.Workspace,
) (scanner.Invocation, error) {
	if t.BaseURL == "" || t.SpecPath == "" {
		return scanner.Invocation{}, errors.New("a target and an OpenAPI document are needed")
	}
	spec, err := filepath.Abs(t.SpecPath)
	if err != nil {
		return scanner.Invocation{}, err
	}
	if real, err := filepath.EvalSymlinks(spec); err == nil {
		spec = real
	}
	ext := strings.ToLower(filepath.Ext(spec))
	if ext != ".json" && ext != ".yaml" && ext != ".yml" {
		ext = ".json"
	}
	specIn := containerSpec + "/openapi" + ext

	phases := "examples,coverage,fuzzing"
	if t.Profile == model.ProfileAggressive {
		phases += ",stateful"
	}
	args := []string{
		"run", specIn,
		"--url", t.BaseURL,
		// Every request goes to the gateway, the only address this container
		// can reach.
		"--proxy", scanner.GatewayProxyURL,
		"--checks", strings.Join(checks, ","),
		"--phases", phases,
		"--max-examples", "20",
		"--request-timeout", "10",
		// No --max-time: with one, fuzzing repeats until the time is spent
		// and the run's memory grows with it until the container is killed
		// (seen live on crAPI at 2 GiB). Each phase runs once, bounded by
		// --max-examples; the engine's timeout still bounds the whole run.
		"--seed", seed,
		"--generation-deterministic",
		// One worker: load on the target stays what pacing allows, and
		// memory stays bounded. (Deterministic generation already keeps no
		// example database; Schemathesis refuses one alongside it.)
		"--workers", "1",
		// The coverage report is written to the working directory, which is
		// read-only; it goes to the workspace and is not read.
		"--coverage-report-html-path", containerWork + "/schema-coverage.html",
		"--report", "junit",
		"--report-junit-path", containerWork + "/" + junitFile,
	}
	if t.Profile != model.ProfileAggressive {
		// Reads only: anything else would be refused by the guard, and a run
		// that mostly collects refusals tells nobody anything.
		args = append(args, "--include-method", "GET", "--include-method", "HEAD")
	}
	if w.CACert != "" {
		args = append(args, "--tls-verify", containerWork+"/"+filepath.Base(w.CACert))
	}
	return scanner.Invocation{
		Run: container.RunSpec{
			Args: args,
			Mounts: []container.Mount{
				{Source: w.Dir, Target: containerWork},
				{Source: spec, Target: specIn, ReadOnly: true},
			},
			ReadOnlyRoot: true,
			Tmpfs:        []string{"/tmp"},
			Env:          map[string]string{"HOME": "/tmp"},
		},
		Provenance: scanner.Provenance{RuleSource: "Schemathesis checks " + strings.Join(checks, ", ") +
			"; phases " + phases + "; seed " + seed},
	}, nil
}

// junit is the subset of the JUnit report read.
type junit struct {
	Suites []suite `xml:"testsuite"`
}

type suite struct {
	Cases []struct {
		Name     string `xml:"name,attr"`
		Failures []struct {
			Message string `xml:"message,attr"`
			Type    string `xml:"type,attr"`
			Text    string `xml:",chardata"`
		} `xml:"failure"`
		Errors []struct {
			Message string `xml:"message,attr"`
		} `xml:"error"`
	} `xml:"testcase"`
}

// maxEvidence bounds the failure text kept: it quotes target responses.
const maxEvidence = 2000

// Normalize reads the JUnit report. Exit status 1 means a check failed, which
// is a result; a report that is missing or unreadable is a failure.
func (Engine) Normalize(
	_ []byte, w scanner.Workspace, _ scanner.Provenance, _ scanner.Settings,
) (scanner.Normalized, error) {
	raw, err := scanner.ReadOutput(w, junitFile)
	if err != nil {
		return scanner.Normalized{}, fmt.Errorf("no report was written: %v", err)
	}
	var doc junit
	if err := xml.Unmarshal(raw, &doc); err != nil {
		// A report with a single <testsuite> root.
		var one suite
		if err2 := xml.Unmarshal(raw, &one); err2 != nil {
			return scanner.Normalized{}, fmt.Errorf("the Schemathesis report is not readable JUnit XML: %w", err)
		}
		doc.Suites = []suite{one}
	}
	var out scanner.Normalized
	errored := 0
	for _, su := range doc.Suites {
		for _, c := range su.Cases {
			errored += len(c.Errors)
			for _, f := range c.Failures {
				evidence := strings.TrimSpace(f.Text)
				if len(evidence) > maxEvidence {
					evidence = evidence[:maxEvidence]
				}
				// One failure element carries every failure code found on
				// the operation, comma-separated in its message.
				for _, code := range failureCodes(f.Message) {
					k := kindOf(code)
					out.Observations = append(out.Observations, scanner.Observation{
						RuleID:   k.check,
						RuleName: k.title,
						// The code tells two failures of one check apart,
						// such as ST101 and ST102 on one operation.
						Variant: code,
						// The operation, as Schemathesis names it: "GET /items".
						Location: c.Name,
						Detail:   fmt.Sprintf("Schemathesis %s: %s on %s", code, k.title, c.Name),
						// Failure text quotes the target's response; the
						// caller sanitizes and redacts it before anything is
						// kept.
						Evidence: evidence,
					})
				}
			}
		}
	}
	if errored > 0 {
		out.Partial = true
		out.Limitations = append(out.Limitations, fmt.Sprintf(
			"Schemathesis could not test %d operation(s) to completion", errored))
	}
	out.Limitations = append(out.Limitations,
		"Schemathesis tested only the operations the OpenAPI document declares, as the anonymous "+
			"identity: an operation that needs a signed-in user mostly answered with a denial",
		"Schemathesis results are observations: no weakness class is counted as assessed because it ran")
	sort.Strings(out.Limitations)
	return out, nil
}

// kind is what a Schemathesis failure code means: the check that raised it and
// the title Schemathesis gives it.
type kind struct{ check, title string }

// kinds are the failure codes the checks this integration runs can raise, as
// schemathesis/core/failures.py in the pinned 4.36.1 image defines them.
var kinds = map[string]kind{
	"ST101": {"not_a_server_error", "Server error"},
	"ST102": {"not_a_server_error", "Server error on undeclared request Content-Type"},
	"ST121": {"not_a_server_error", "Server error on Accept header"},
	"ST201": {"negative_data_rejection", "Schema-violating request accepted"},
}

// codePattern is the shape of a failure code. Anything else in the message is
// dropped: rule ids and variants become part of a finding's id, and are never
// built from text the target could influence.
var codePattern = regexp.MustCompile(`^ST[0-9]{3}$`)

// failureCodes reads the codes in a failure's message, "ST101, ST201". A
// message with none, from a version that formats it otherwise, still yields
// one observation.
func failureCodes(message string) []string {
	var codes []string
	seen := map[string]bool{}
	for _, part := range strings.Split(message, ",") {
		c := strings.TrimSpace(part)
		if codePattern.MatchString(c) && !seen[c] {
			seen[c] = true
			codes = append(codes, c)
		}
	}
	if len(codes) == 0 {
		codes = []string{"unknown"}
	}
	return codes
}

func kindOf(code string) kind {
	if k, ok := kinds[code]; ok {
		return k
	}
	return kind{"check_failed", "Check failed"}
}
