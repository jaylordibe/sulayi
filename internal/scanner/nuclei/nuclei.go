// Package nuclei runs ProjectDiscovery's Nuclei as an external engine.
//
// Nuclei is the first engine integrated because it is the cheapest to supervise
// honestly: one static Go binary, no daemon, no JVM, and a structured output
// mode. Proving the boundary here before ZAP is a deliberate ordering — a
// process-supervision mistake found with Nuclei costs a test, and the same
// mistake found with ZAP costs an orphaned JVM.
//
// Every flag below was checked against the flag definitions in Nuclei v3.11.x
// rather than remembered. The distinction that matters is which unsafe
// behaviours are off by default and which have to be turned off explicitly:
// -code, -headless, -allow-local-file-access, -follow-redirects and -dashboard
// all default to false and are simply never passed, while
// -disable-unsigned-templates, -no-interactsh and -disable-update-check default
// to false and must be passed to get the safe behaviour.
package nuclei

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// Engine is the Nuclei integration.
type Engine struct{}

// New returns the Nuclei engine.
func New() scanner.Engine { return Engine{} }

// Meta identifies the engine.
func (Engine) Meta() scanner.Meta {
	return scanner.Meta{
		ExitStatusIsError: true,
		StreamsResults:    true,
		ID:                "nuclei",
		Title:             "Nuclei",
		// What Nuclei can look for, given templates that cover it. Claiming a
		// capability is not the same as having covered it: see Normalize, which
		// only reports coverage the run actually earned.
		Capabilities: []scanner.Capability{
			scanner.Capability(catalog.Label("CWE-1395")),
		},
		Unlocks: "known CVEs, misconfigurations and technology fingerprints, from the pinned template corpus or templates you supply",
	}
}

// RequiredProfile is the safety profile a Nuclei run needs.
//
// Verification, not discovery. Nuclei sends real probe requests chosen by
// templates Sulayi did not write and cannot read, so it is not reconnaissance
// however benign a particular corpus happens to be. It is not gated at
// intrusive either, which would be its own dishonesty: that would imply Sulayi
// knows the templates are destructive, and it does not know what they are at
// all.
func (Engine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileStandard }

// Prerequisite: none beyond the target the registry declares. The template
// corpus is the registry's, unless the operator supplies one.
func (Engine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

// Invocation builds the argument vector.
//
// It is a vector, never a string, so a target URL containing a semicolon, a
// backtick or a newline is one argument and stays data.
func (Engine) Invocation(
	t scanner.Target, s scanner.Settings, r engines.Resolved, w scanner.Workspace,
) (scanner.Invocation, error) {
	if t.BaseURL == "" {
		return scanner.Invocation{}, errors.New("no target URL was given")
	}

	// The corpus is the registry's pinned archive, verified and unpacked into
	// this run's workspace, unless the operator supplies a directory.
	templates := strings.TrimSpace(s.RuleSource)
	pinned := templates == ""
	if pinned {
		if r.CorpusArchive == "" {
			return scanner.Invocation{}, errors.New("the template corpus was not resolved")
		}
		templates = filepath.Join(w.Dir, "templates")
		if err := engines.ExtractTarGz(r.CorpusArchive, templates, 1, maxCorpusBytes, maxTemplates); err != nil {
			return scanner.Invocation{}, fmt.Errorf("the pinned template corpus could not be unpacked: %w", err)
		}
	}
	info, err := os.Stat(templates)
	if err != nil || !info.IsDir() {
		return scanner.Invocation{}, fmt.Errorf(
			"the configured template directory %s is not a readable directory", templates)
	}
	absTemplates, err := filepath.Abs(templates)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the template directory path is not usable: %w", err)
	}
	if real, err := filepath.EvalSymlinks(absTemplates); err == nil {
		absTemplates = real
	}

	corpus, err := inspectCorpus(absTemplates)
	if err != nil {
		return scanner.Invocation{}, fmt.Errorf("the template directory %s could not be read: %w",
			absTemplates, err)
	}
	if corpus.total == 0 {
		return scanner.Invocation{}, fmt.Errorf(
			"the template directory %s contains no templates. Running Nuclei against an "+
				"empty corpus would produce a scan that finds nothing because it looked for "+
				"nothing", absTemplates)
	}
	allowUnsigned := s.Extra["allowUnsignedTemplates"] == "true"
	if corpus.signed == 0 && !allowUnsigned {
		return scanner.Invocation{}, fmt.Errorf(
			"none of the %d templates in %s carries a Nuclei signature, and unsigned templates are "+
				"excluded from execution, so this run would check nothing and report no findings. "+
				"Either point engines.nuclei.templates at a signed corpus, or set "+
				"engines.nuclei.allowUnsignedTemplates: true to state that you trust this "+
				"directory — templates are executable security logic, so that is a decision to "+
				"make deliberately", corpus.total, absTemplates)
	}

	args := []string{
		"-target", t.BaseURL,
		"-templates", containerTemplates,

		// Structured output on stdout; terminal text is never scraped.
		"-jsonl",
		"-silent",
		"-no-color",

		// Every request goes to Sulayi's gateway, which is the only thing
		// this container can reach. -proxy-internal sends Nuclei's own
		// requests there too, where they are refused as out of scope.
		"-proxy", scanner.GatewayProxyURL,
		"-proxy-internal",

		// Out-of-band callbacks would go to a third-party service; with no
		// network they would also only fail slowly.
		"-no-interactsh",
		"-disable-update-check",

		"-timeout", strconv.Itoa(perRequestTimeoutSeconds),
		"-retries", "1",
		"-rate-limit", strconv.Itoa(rateLimit(s)),
	}
	// Not passed, and listed so the decision is visible: -code,
	// -headless, -allow-local-file-access, -follow-redirects, -dashboard,
	// -cloud-upload, -update-templates, -interactsh-server.
	if !allowUnsigned {
		args = append(args, "-disable-unsigned-templates")
	}
	if sev := severities(s); len(sev) > 0 {
		args = append(args, "-severity", strings.Join(sev, ","))
	}

	source := describeTemplates(absTemplates, corpus, allowUnsigned)
	if pinned {
		source = fmt.Sprintf("nuclei-templates %s, the registry's pinned archive (sha256-verified)", r.CorpusVersion) +
			describeSignatures(corpus, allowUnsigned)
	}
	return scanner.Invocation{
		Run: container.RunSpec{
			ReadOnlyRoot: true,
			Tmpfs:        []string{"/tmp"},
			Env:          map[string]string{"HOME": "/tmp"},
			Mounts:       []container.Mount{{Source: absTemplates, Target: containerTemplates, ReadOnly: true}},
			Args:         args,
		},
		Provenance: scanner.Provenance{RuleSource: source},
	}, nil
}

// containerTemplates is where the corpus is mounted, read-only.
const containerTemplates = "/templates"

// maxCorpusBytes bounds an unpacked template corpus.
const maxCorpusBytes = 512 << 20

// perRequestTimeoutSeconds bounds one Nuclei request.
const perRequestTimeoutSeconds = 10

// rateLimit returns the requests-per-second cap for a run.
func rateLimit(s scanner.Settings) int {
	if v, ok := s.Extra["rateLimit"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			return n
		}
	}
	return 50
}

// severities returns the validated severity filter.
//
// The values are checked against Nuclei's own vocabulary rather than passed
// through. An operator-supplied string reaching an argument vector is data, but
// data that Nuclei will reject is a failed scan, and a failed scan reads as
// coverage that did not happen.
func severities(s scanner.Settings) []string {
	valid := map[string]bool{
		"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true,
	}
	var out []string
	for _, v := range s.Severity {
		v = strings.ToLower(strings.TrimSpace(v))
		if valid[v] {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// describeTemplates records where the corpus came from and pins it if it can.
//
// A directory path alone does not identify a corpus: the same path holds
// different templates next week. If the directory is a git checkout its commit
// is recorded, which is what makes a result reproducible. What the run will
// actually execute is recorded too, because "1000 templates on disk" and "1000
// templates executed" are different claims whenever any of them is unsigned.
func describeTemplates(dir string, c corpus, allowUnsigned bool) string {
	desc := "operator-supplied directory " + dir
	if head, err := gitHead(dir); err == nil && head != "" {
		desc += " at commit " + head
	} else {
		desc += " (not a git checkout, so the corpus is not pinned and a later run may " +
			"use different templates)"
	}
	return desc + describeSignatures(c, allowUnsigned)
}

// describeSignatures says how much of a corpus will run.
func describeSignatures(c corpus, allowUnsigned bool) string {
	switch {
	case allowUnsigned:
		return fmt.Sprintf("; %d templates, signature checking waived by "+
			"engines.nuclei.allowUnsignedTemplates, so they are trusted on the operator's word "+
			"alone", c.total)
	case c.unsigned > 0:
		return fmt.Sprintf("; %d of %d templates are signed and the remaining %d are excluded "+
			"from execution, so the corpus that ran is smaller than the directory",
			c.signed, c.total, c.unsigned)
	default:
		return fmt.Sprintf("; %d signed templates", c.signed)
	}
}

func gitHead(dir string) (string, error) {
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

// corpus is what a template directory holds.
type corpus struct {
	total    int
	signed   int
	unsigned int
}

// maxTemplates bounds the walk so a directory that is not a template corpus —
// a home directory, a checkout of something else — cannot stall a run.
const maxTemplates = 100000

// maxTemplateBytes bounds one file read. A Nuclei template is a few kilobytes;
// anything far larger is not one, and reading it would only cost memory.
const maxTemplateBytes = 1 << 20

// inspectCorpus counts templates and how many carry a Nuclei signature.
//
// Nuclei signs a template by appending a "# digest:" line, so signedness is
// readable without running anything. This is a count, not a verification: only
// Nuclei itself checks that a digest matches, and this code deliberately does
// not reimplement that. What it establishes is the difference between a corpus
// Nuclei will execute and one it will silently skip in full.
func inspectCorpus(dir string) (corpus, error) {
	var c corpus
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			// An unreadable subdirectory is not a reason to abandon the corpus.
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			return nil
		}
		c.total++
		if isSigned(path) {
			c.signed++
		} else {
			c.unsigned++
		}
		if c.total >= maxTemplates {
			return filepath.SkipAll
		}
		return nil
	})
	return c, err
}

// isSigned reports whether a template file carries a Nuclei digest line.
func isSigned(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxTemplateBytes {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "# digest:") {
			return true
		}
	}
	return false
}
