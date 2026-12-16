// Package trivy runs Trivy against an application checkout for known
// vulnerable dependencies and insecure infrastructure-as-code, in a container
// with no network, the checkout mounted read-only and a vulnerability database
// Sulayi installed and recorded (ADR-0030).
//
// Trivy never updates anything during an assessment: its database, its Java
// index and its misconfiguration checks are all held still, and the database
// digest and fetch time are recorded in the report. A run against a database a
// month old is still a valid run; it is a run that says so.
package trivy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

const (
	containerSource = "/src"
	containerCache  = "/cache"
)

// Capabilities.
var (
	// Dependencies is the known-vulnerable-component class.
	Dependencies = scanner.Capability(catalog.Label("CWE-1395"))
	// Infrastructure is insecure infrastructure-as-code.
	Infrastructure scanner.Capability = "insecure infrastructure-as-code configuration (Dockerfile, Kubernetes, Terraform, CloudFormation, Helm)"
)

// Engine is the Trivy integration.
type Engine struct{}

// New returns the Trivy engine.
func New() scanner.Engine { return Engine{} }

// Meta identifies the engine.
func (Engine) Meta() scanner.Meta {
	return scanner.Meta{
		ExitStatusIsError: true,
		ID:                "trivy",
		Title:             "Trivy",
		Capabilities:      []scanner.Capability{Dependencies, Infrastructure},
		Unlocks:           "known vulnerable dependencies and insecure infrastructure-as-code in the checkout",
	}
}

// RequiredProfile is safe: Trivy reads local files and has no network.
func (Engine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileSafe }

// Prerequisite: none beyond the checkout the registry declares.
func (Engine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

// Invocation builds the container run.
func (Engine) Invocation(
	t scanner.Target, s scanner.Settings, r engines.Resolved, _ scanner.Workspace,
) (scanner.Invocation, error) {
	root, err := realDir(t.SourceRoot)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the source root is not usable: %w", err)
	}
	if r.DatabaseDir == "" {
		return scanner.Invocation{}, errors.New("no vulnerability database was resolved")
	}
	inv := scanner.Invocation{
		Run: container.RunSpec{
			ReadOnlyRoot: true,
			Tmpfs:        []string{"/tmp"},
			Env:          map[string]string{"HOME": "/tmp", "TMPDIR": "/tmp"},
			Mounts: []container.Mount{
				{Source: root, Target: containerSource, ReadOnly: true},
				{Source: r.DatabaseDir, Target: containerCache, ReadOnly: true},
			},
			Args: []string{
				"fs",
				"--scanners", "vuln,misconfig",
				"--format", "json",
				"--cache-dir", containerCache,
				// The analysis cache is kept in memory, so the database
				// directory can be mounted read-only.
				"--cache-backend", "memory",
				"--skip-db-update",
				"--skip-java-db-update",
				"--skip-check-update",
				"--offline-scan",
				"--skip-version-check",
				"--disable-telemetry",
				"--quiet",
				"--exit-code", "0",
			},
		},
	}
	if len(s.Severity) > 0 {
		var sev []string
		for _, v := range s.Severity {
			v = strings.ToUpper(strings.TrimSpace(v))
			switch v {
			case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
				sev = append(sev, v)
			default:
				return scanner.Invocation{}, fmt.Errorf("engines.trivy.severity %q is not one of Trivy's "+
					"severities (unknown, low, medium, high, critical)", v)
			}
		}
		inv.Run.Args = append(inv.Run.Args, "--severity", strings.Join(sev, ","))
	}
	inv.Run.Args = append(inv.Run.Args, containerSource)
	return inv, nil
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

// report is the part of Trivy's JSON document this reads.
type report struct {
	SchemaVersion int `json:"SchemaVersion"`
	Results       []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Type            string `json:"Type"`
		Vulnerabilities []struct {
			VulnerabilityID  string   `json:"VulnerabilityID"`
			PkgName          string   `json:"PkgName"`
			InstalledVersion string   `json:"InstalledVersion"`
			FixedVersion     string   `json:"FixedVersion"`
			Severity         string   `json:"Severity"`
			Title            string   `json:"Title"`
			CweIDs           []string `json:"CweIDs"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID            string `json:"ID"`
			AVDID         string `json:"AVDID"`
			Title         string `json:"Title"`
			Message       string `json:"Message"`
			Severity      string `json:"Severity"`
			Status        string `json:"Status"`
			CauseMetadata struct {
				StartLine int `json:"StartLine"`
			} `json:"CauseMetadata"`
		} `json:"Misconfigurations"`
	} `json:"Results"`
}

// Normalize turns Trivy's JSON document into observations.
func (Engine) Normalize(stdout []byte, _ scanner.Workspace, p scanner.Provenance, _ scanner.Settings) (scanner.Normalized, error) {
	if len(stdout) == 0 {
		return scanner.Normalized{}, errors.New("Trivy produced no results document")
	}
	var doc report
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return scanner.Normalized{}, fmt.Errorf("the results document is not readable JSON: %w", err)
	}
	if doc.SchemaVersion != 2 {
		return scanner.Normalized{}, fmt.Errorf("the results document has schema version %d, and this "+
			"integration reads version 2", doc.SchemaVersion)
	}

	var out scanner.Normalized
	// A class is covered only when Trivy found something of that kind to
	// assess: a checkout with no lock file Trivy recognises assessed no
	// dependencies, whatever the empty result looks like.
	var sawPackages, sawConfig bool
	for _, res := range doc.Results {
		switch res.Class {
		case "lang-pkgs", "os-pkgs":
			sawPackages = true
		case "config":
			sawConfig = true
		}
		target := strings.TrimPrefix(strings.TrimPrefix(res.Target, containerSource), "/")
		for _, v := range res.Vulnerabilities {
			if v.VulnerabilityID == "" {
				continue
			}
			fixed := "no fixed version is published"
			if v.FixedVersion != "" {
				fixed = "fixed in " + v.FixedVersion
			}
			out.Observations = append(out.Observations, scanner.Observation{
				RuleID:         v.VulnerabilityID,
				RuleName:       strings.TrimSpace(v.VulnerabilityID + " in " + v.PkgName),
				Location:       target + " (" + v.PkgName + "@" + v.InstalledVersion + ")",
				SourceSeverity: v.Severity,
				References:     append([]string{v.VulnerabilityID}, v.CweIDs...),
				Detail: fmt.Sprintf("Trivy reports %s in %s %s, declared in %s (%s). %s",
					v.VulnerabilityID, v.PkgName, v.InstalledVersion, target, fixed, v.Title),
			})
		}
		for _, m := range res.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			id := m.AVDID
			if id == "" {
				id = m.ID
			}
			if id == "" {
				continue
			}
			loc := target
			if m.CauseMetadata.StartLine > 0 {
				loc = fmt.Sprintf("%s:%d", target, m.CauseMetadata.StartLine)
			}
			out.Observations = append(out.Observations, scanner.Observation{
				RuleID:         id,
				RuleName:       m.Title,
				Location:       loc,
				SourceSeverity: m.Severity,
				Detail:         fmt.Sprintf("Trivy reports %s at %s: %s", id, loc, m.Message),
			})
		}
	}
	if sawPackages {
		out.Covered = append(out.Covered, Dependencies)
	} else {
		out.Limitations = append(out.Limitations, "Trivy found no dependency manifest or lock file it "+
			"recognises, so dependencies were not assessed")
	}
	if sawConfig {
		out.Covered = append(out.Covered, Infrastructure)
	}
	out.Limitations = append(out.Limitations,
		"dependency results come from manifests and lock files in the checkout as Trivy resolves them "+
			"offline: a dependency installed some other way, or one Trivy cannot resolve without the "+
			"network, was not assessed",
		"Trivy matched against the database in its provenance ("+p.RuleSource+"); a vulnerability "+
			"published after that database was fetched was not looked for",
		"container images themselves were not scanned: only their build files in the checkout",
		"Java archives (.jar, .war, .ear) were not assessed: Sulayi does not install Trivy's Java "+
			"database, and without it Trivy skips them silently",
	)
	sort.Strings(out.Limitations)
	return out, nil
}
