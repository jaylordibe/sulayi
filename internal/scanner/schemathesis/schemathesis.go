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
	"sort"
	"strconv"
	"strings"
	"time"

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
// documented at schemathesis.readthedocs.io/en/stable/reference/cli/.
func (Engine) Invocation(
	t scanner.Target, s scanner.Settings, _ engines.Resolved, w scanner.Workspace,
) (scanner.Invocation, error) {
	if t.BaseURL == "" || t.SpecPath == "" {
		return scanner.Invocation{}, errors.New("Schemathesis needs a target and an OpenAPI document")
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

	budget := s.Timeout() - 30*time.Second
	if budget < time.Minute {
		budget = time.Minute
	}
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
		"--max-time", strconv.Itoa(int(budget / time.Second)),
		"--seed", seed,
		"--generation-deterministic",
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
		return scanner.Normalized{}, fmt.Errorf("Schemathesis wrote no report: %v", err)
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
				title := firstLine(firstNonEmpty(f.Message, f.Type, f.Text))
				if title == "" {
					title = "check failed"
				}
				evidence := strings.TrimSpace(f.Text)
				if len(evidence) > maxEvidence {
					evidence = evidence[:maxEvidence]
				}
				out.Observations = append(out.Observations, scanner.Observation{
					RuleID:   ruleID(f.Message + " " + f.Type + " " + title),
					RuleName: title,
					// The operation, as Schemathesis names it: "GET /items".
					Location: c.Name,
					Detail:   fmt.Sprintf("Schemathesis: %s on %s", title, c.Name),
					// Failure text quotes the target's response; the caller
					// sanitizes and redacts it before anything is kept.
					Evidence: evidence,
				})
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

// ruleID names the check that failed, from the checks this integration runs.
// It is never built from the failure text, which quotes the target's
// response, because a rule id becomes part of a finding's id.
func ruleID(text string) string {
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "not_a_server_error") || strings.Contains(t, "server error"):
		return "not_a_server_error"
	case strings.Contains(t, "negative_data_rejection") || strings.Contains(t, "schema-violating") ||
		strings.Contains(t, "accepted") && strings.Contains(t, "invalid"):
		return "negative_data_rejection"
	}
	return "check_failed"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(strings.TrimLeft(s, "-*# "))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
