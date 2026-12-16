// Package sast runs opengrep or Semgrep CE as an external engine, in a
// container with no network and the checkout mounted read-only (ADR-0030).
//
// One integration covers both, and that is an evidence-based choice rather than
// symmetry for its own sake. opengrep is a fork of Semgrep's open-source engine:
// both are LGPL-2.1, both take `--config` and both emit the same `--json`
// document, so supporting the second costs a name in a list. Supporting it is
// worth doing because the two differ in ways an operator may care about:
// Semgrep's metrics default to AUTO, which sends telemetry when rules are pulled
// from its registry, and its registry rules are licensed for internal use only —
// which is why this project has a CI check forbidding references to them.
//
// The most important thing this package does not do is bundle rules. A rule
// corpus is somebody else's licensed work and somebody else's security opinion.
// The operator supplies it, and its location is recorded so a result can be
// reproduced.
package sast

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// containerSource and containerRules are where the checkout and the rules are
// mounted, read-only. Results name files relative to containerSource, so no
// host path reaches a report.
const (
	containerSource = "/src"
	containerRules  = "/rules"
	opengrepBinary  = "/opt/sulayi/opengrep"
)

// Engine is the static-analysis integration, for one of the two analysers.
type Engine struct {
	opengrep bool
}

// Opengrep returns the integration that runs opengrep, the preferred analyser.
func Opengrep() scanner.Engine { return Engine{opengrep: true} }

// Semgrep returns the integration that runs Semgrep CE.
func Semgrep() scanner.Engine { return Engine{} }

// For returns the analyser an operator chose: opengrep unless "semgrep".
func For(name string) scanner.Engine {
	if name == "semgrep" {
		return Semgrep()
	}
	return Opengrep()
}

// Capability is what a source analyser covers: whatever the supplied rules
// look for, which Sulayi cannot know, so it names no weakness class.
const Capability scanner.Capability = "source analysis (bring your own rules; registry rules are not redistributable)"

// Meta identifies the engine.
func (e Engine) Meta() scanner.Meta {
	id, title := "semgrep", "Semgrep CE"
	if e.opengrep {
		id, title = "opengrep", "opengrep"
	}
	return scanner.Meta{
		ExitStatusIsError: true,
		ID:                id,
		Title:             title,
		Capabilities:      []scanner.Capability{Capability},
		Unlocks: "source-level observations from rules you supply, for classes runtime testing " +
			"cannot reach",
	}
}

// RequiredProfile is safe: the analyser reads local files and has no network.
func (Engine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileSafe }

// Prerequisite is a local rule source. Sulayi ships no rules.
func (Engine) Prerequisite(_ scanner.Target, s scanner.Settings) string {
	if strings.TrimSpace(s.RuleSource) == "" {
		return "source analysis needs rules at engines.sast.rules; Sulayi ships none and will not " +
			"pull them from a registry"
	}
	return ""
}

// Invocation builds the container run.
func (e Engine) Invocation(
	t scanner.Target, s scanner.Settings, r engines.Resolved, _ scanner.Workspace,
) (scanner.Invocation, error) {
	root, err := realDir(t.SourceRoot)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the source root is not usable: %w", err)
	}

	rules := strings.TrimSpace(s.RuleSource)
	if !isLocalPath(rules) {
		return scanner.Invocation{}, fmt.Errorf(
			"the rule source %q is not a local path. Sulayi only accepts local rules: a "+
				"registry identifier would fetch over the network and, for Semgrep, enable "+
				"telemetry", rules)
	}
	absRules, err := filepath.Abs(rules)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the rule source path is not usable: %w", err)
	}
	if real, err := filepath.EvalSymlinks(absRules); err == nil {
		absRules = real
	}
	info, err := os.Stat(absRules)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the rule source %s cannot be read", absRules)
	}
	rulesInContainer := containerRules
	if !info.IsDir() {
		rulesInContainer = containerRules + "/" + sanitizeName(filepath.Base(absRules))
	}

	run := container.RunSpec{
		ReadOnlyRoot: true,
		Tmpfs:        []string{"/tmp"},
		Env:          map[string]string{"HOME": "/tmp", "XDG_CACHE_HOME": "/tmp", "XDG_CONFIG_HOME": "/tmp"},
		Mounts: []container.Mount{
			{Source: root, Target: containerSource, ReadOnly: true},
			{Source: absRules, Target: rulesInContainer, ReadOnly: true},
		},
	}
	if e.opengrep {
		if r.Artifact == "" {
			return scanner.Invocation{}, errors.New("the opengrep binary was not resolved")
		}
		run.Entrypoint = opengrepBinary
		run.Mounts = append(run.Mounts, container.Mount{Source: r.Artifact, Target: opengrepBinary, ReadOnly: true})
		run.Args = []string{
			"scan",
			"--config", rulesInContainer,
			"--json",
			"--no-git-ignore",
			// Without it a rule loaded from a file is renamed to include the
			// file's path, so the operator's layout ends up in every finding.
			"--no-rewrite-rule-ids",
			containerSource,
		}
	} else {
		// Semgrep's metrics and version check would be network calls; the
		// container has no network, and they are turned off as well so the
		// run does not spend its budget timing out on them.
		run.Env["SEMGREP_SEND_METRICS"] = "off"
		run.Args = []string{
			"semgrep", "scan",
			"--config", rulesInContainer,
			"--json",
			"--metrics=off",
			"--disable-version-check",
			"--quiet",
			"--no-git-ignore",
			"--no-rewrite-rule-ids",
			"--timeout", strconv.Itoa(perRuleTimeoutSeconds),
			"--max-target-bytes", strconv.Itoa(maxTargetBytes),
			containerSource,
		}
	}

	return scanner.Invocation{
		Run: run,
		Provenance: scanner.Provenance{
			RuleSource: describeRules(absRules) + "; " + r.Provenance(),
		},
	}, nil
}

// realDir resolves a directory to its real absolute path, because the runtime
// refuses a mount source that is a symbolic link.
func realDir(p string) (string, error) {
	if p == "" {
		return "", errors.New("no source root is configured")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(real); err != nil || !info.IsDir() {
		return "", fmt.Errorf("%s is not a readable directory", real)
	}
	return real, nil
}

// sanitizeName keeps a mounted file name to characters a container path may
// carry.
func sanitizeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 || strings.Trim(b.String(), ".") == "" {
		return "rules.yaml"
	}
	return b.String()
}

// Per-file budgets passed to Semgrep, so one pathological file cannot consume
// the whole run.
const (
	perRuleTimeoutSeconds = 30
	maxTargetBytes        = 2000000
)

// isLocalPath reports whether a rule source is a filesystem path rather than a
// registry identifier such as "p/default", "r/..." or "auto". // sulayi:refuses-registry
func isLocalPath(v string) bool {
	if v == "" || strings.Contains(v, "://") || v == "auto" {
		return false
	}
	if filepath.IsAbs(v) || strings.HasPrefix(v, ".") {
		return true
	}
	if _, err := os.Stat(v); err == nil {
		return true
	}
	return false
}

// describeRules records where the rules came from, pinned to a commit when the
// directory is a git checkout.
func describeRules(path string) string {
	desc := "operator-supplied rules at " + path
	if head, err := gitHead(path); err == nil && head != "" {
		return desc + " at commit " + head
	}
	return desc + " (not a git checkout, so the rule set is not pinned and a later run may use " +
		"different rules)"
}

// gitHead reads a checkout's current commit without running git.
func gitHead(path string) (string, error) {
	dir := path
	if info, err := os.Stat(path); err == nil && !info.IsDir() {
		dir = filepath.Dir(path)
	}
	head, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	if err != nil {
		return "", err
	}
	line := strings.TrimSpace(string(head))
	if ref, ok := strings.CutPrefix(line, "ref: "); ok {
		b, err := os.ReadFile(filepath.Join(dir, ".git", filepath.FromSlash(ref)))
		if err != nil {
			return "", err
		}
		line = strings.TrimSpace(string(b))
	}
	if len(line) < 7 {
		return "", errors.New("no commit")
	}
	return line[:7], nil
}

// output is the subset of the Semgrep/opengrep JSON document this reads.
type output struct {
	Results []struct {
		CheckID string `json:"check_id"`
		Path    string `json:"path"`
		Start   struct {
			Line int `json:"line"`
		} `json:"start"`
		Extra struct {
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Lines    string `json:"lines"`
			Metadata struct {
				CWE        any    `json:"cwe"`
				OWASP      any    `json:"owasp"`
				Confidence string `json:"confidence"`
			} `json:"metadata"`
		} `json:"extra"`
	} `json:"results"`
	Errors []struct {
		Message string `json:"message"`
		Level   string `json:"level"`
	} `json:"errors"`
	Paths struct {
		Scanned []string `json:"scanned"`
	} `json:"paths"`
}

// Normalize reads the JSON document.
func (Engine) Normalize(
	stdout []byte, _ scanner.Workspace, p scanner.Provenance, _ scanner.Settings,
) (scanner.Normalized, error) {
	if len(stdout) == 0 {
		return scanner.Normalized{}, errors.New("the analyser produced no results document")
	}
	raw := stdout

	var doc output
	if err := json.Unmarshal(raw, &doc); err != nil {
		return scanner.Normalized{}, fmt.Errorf("the results document is not readable JSON: %w", err)
	}

	var out scanner.Normalized
	for _, r := range doc.Results {
		if r.CheckID == "" {
			continue
		}
		location := strings.TrimPrefix(strings.TrimPrefix(r.Path, containerSource), "/")
		if r.Start.Line > 0 {
			location = fmt.Sprintf("%s:%d", location, r.Start.Line)
		}
		out.Observations = append(out.Observations, scanner.Observation{
			RuleID:   r.CheckID,
			RuleName: r.CheckID,
			Location: location,
			// The engine's own severity, verbatim. Semgrep emits ERROR,
			// WARNING and INFO, which is a third scale again and is not
			// translated.
			SourceSeverity:   r.Extra.Severity,
			SourceConfidence: r.Extra.Metadata.Confidence,
			References:       refs(r.Extra.Metadata.CWE),
			Detail: fmt.Sprintf("%s reported %q at %s. %s",
				p.Engine, r.CheckID, location, strings.TrimSpace(r.Extra.Message)),
			// The matched source lines are the application's own code. They are
			// deliberately not imported: a report that quotes source copies an
			// application into an artefact attached to tickets, and secrets live
			// in source.
		})
	}

	for _, e := range doc.Errors {
		if strings.EqualFold(e.Level, "error") {
			out.Partial = true
		}
		out.Limitations = append(out.Limitations,
			"the analyser reported a problem while scanning: "+e.Message)
	}

	if !out.Partial {
		out.Covered = []scanner.Capability{Capability}
	}
	out.Limitations = append(out.Limitations,
		"static analysis reports what the supplied rules match in source: "+p.RuleSource+
			". It is not evidence that anything is reachable or exploitable at runtime, and a "+
			"class no supplied rule covers was not assessed",
		fmt.Sprintf("%d file(s) were scanned; files the analyser skipped are not assessed",
			len(doc.Paths.Scanned)))
	sort.Strings(out.Limitations)
	return out, nil
}

// refs extracts CWE identifiers, which the metadata types loosely.
func refs(v any) []string {
	var raw []string
	switch t := v.(type) {
	case string:
		if t != "" {
			raw = []string{t}
		}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				raw = append(raw, s)
			}
		}
	}
	var out []string
	for _, r := range raw {
		// Semgrep writes "CWE-89: Improper Neutralization..."; keep the id.
		if id, _, found := strings.Cut(r, ":"); found {
			r = id
		}
		if r = strings.TrimSpace(r); r != "" {
			out = append(out, strings.ToUpper(r))
		}
	}
	sort.Strings(out)
	return out
}
