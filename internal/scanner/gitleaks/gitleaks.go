// Package gitleaks runs Gitleaks against an application checkout, and its git
// history when there is one, in a container with no network and the checkout
// mounted read-only (ADR-0030).
//
// A secret found is a credential, so nothing that would reproduce it is
// imported: Gitleaks is asked to redact, and the matched text and the secret
// fields of its report are never read. An observation says which rule fired,
// in which file at which line, and in which commit.
package gitleaks

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

const containerSource = "/src"

// Secrets is the capability.
const Secrets scanner.Capability = "secrets committed to source or its git history"

// Engine is the Gitleaks integration.
type Engine struct{}

// New returns the Gitleaks engine.
func New() scanner.Engine { return Engine{} }

// Meta identifies the engine.
func (Engine) Meta() scanner.Meta {
	return scanner.Meta{
		ExitStatusIsError: true,
		ID:                "gitleaks",
		Title:             "Gitleaks",
		Capabilities:      []scanner.Capability{Secrets},
		Unlocks:           "secrets committed to the checkout and its git history",
	}
}

// RequiredProfile is safe: Gitleaks reads local files and has no network.
func (Engine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileSafe }

// Prerequisite: none beyond the checkout the registry declares.
func (Engine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

// Invocation builds the container run.
func (Engine) Invocation(
	t scanner.Target, _ scanner.Settings, _ engines.Resolved, _ scanner.Workspace,
) (scanner.Invocation, error) {
	root, err := realDir(t.SourceRoot)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the source root is not usable: %w", err)
	}
	mode := "dir"
	scope := "the files in the checkout"
	if info, err := os.Stat(filepath.Join(root, ".git")); err == nil && info.IsDir() {
		mode = "git"
		scope = "the checkout's git history"
		if _, err := os.Stat(filepath.Join(root, ".git", "shallow")); err == nil {
			scope = "the checkout's git history, which is a shallow clone: commits before its cut-off " +
				"were not scanned"
		}
	}
	// Gitleaks reads a configuration or ignore file from the checkout it scans
	// when it is given none. The checkout's authors can therefore extend,
	// narrow or switch off the rules, and the provenance has to say so.
	rules := "Gitleaks' built-in rules"
	var local []string
	for _, f := range []string{".gitleaks.toml", ".gitleaksignore"} {
		if _, err := os.Lstat(filepath.Join(root, f)); err == nil {
			local = append(local, f)
		}
	}
	if len(local) > 0 {
		rules = "Gitleaks' rules as changed by the checkout's own " + strings.Join(local, " and ") +
			", which can allow-list or disable any rule"
	}
	return scanner.Invocation{
		Run: container.RunSpec{
			ReadOnlyRoot: true,
			Tmpfs:        []string{"/tmp"},
			Env: map[string]string{
				"HOME": "/tmp",
				// The mounted repository belongs to another user, which git
				// otherwise refuses to read.
				"GIT_CONFIG_COUNT":   "1",
				"GIT_CONFIG_KEY_0":   "safe.directory",
				"GIT_CONFIG_VALUE_0": containerSource,
			},
			Mounts: []container.Mount{{Source: root, Target: containerSource, ReadOnly: true}},
			Args: []string{
				mode, containerSource,
				"--report-format", "json",
				"--report-path", "-", // stdout; /dev/stdout is silently not written
				"--redact",
				"--no-banner",
				"--log-level", "error",
				"--exit-code", "0",
			},
		},
		Provenance: scanner.Provenance{RuleSource: rules + ", over " + scope},
	}, nil
}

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

// leak is the part of a Gitleaks finding this reads. Secret, Match and Line
// are deliberately absent: they hold the credential.
type leak struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	Commit      string `json:"Commit"`
}

// Normalize turns Gitleaks' JSON report into observations.
func (Engine) Normalize(stdout []byte, _ scanner.Workspace, p scanner.Provenance, _ scanner.Settings) (scanner.Normalized, error) {
	body := strings.TrimSpace(string(stdout))
	if body == "" {
		return scanner.Normalized{}, errors.New("Gitleaks produced no report")
	}
	var leaks []leak
	if err := json.Unmarshal([]byte(body), &leaks); err != nil {
		return scanner.Normalized{}, fmt.Errorf("the report is not readable JSON: %w", err)
	}
	var out scanner.Normalized
	for _, l := range leaks {
		if l.RuleID == "" {
			continue
		}
		file := strings.TrimPrefix(strings.TrimPrefix(l.File, containerSource), "/")
		loc := fmt.Sprintf("%s:%d", file, l.StartLine)
		if len(l.Commit) >= 12 {
			loc += " in commit " + l.Commit[:12]
		}
		out.Observations = append(out.Observations, scanner.Observation{
			RuleID:   l.RuleID,
			RuleName: l.Description,
			Location: loc,
			Detail: fmt.Sprintf("Gitleaks' %s rule matched at %s. The matched value is not reproduced "+
				"here; treat it as exposed and rotate it, whether or not it has since been removed, "+
				"because git history keeps it", l.RuleID, loc),
		})
	}
	out.Covered = []scanner.Capability{Secrets}
	out.Limitations = []string{
		"secret detection is pattern-based (" + p.RuleSource + "): a secret in a format no rule " +
			"describes was not found",
	}
	return out, nil
}
