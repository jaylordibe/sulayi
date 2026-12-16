// Package zap runs ZAP as an external engine.
//
// ZAP is integrated second, on the boundary Nuclei proved, because it is the
// harder process to supervise: a JVM, helper processes, and in some modes a
// browser. That is exactly why the process-group cleanup was tested with a
// deliberately forking fake engine before this package existed.
//
// The integration is deliberately the smallest reproducible one: `zap.sh -cmd
// -autorun` with an automation plan Sulayi writes, which runs to completion and
// exits, writing a JSON report. It is not the daemon-plus-API mode. A
// long-lived daemon means a port, a lifecycle and an API key to manage, and a
// whole class of "did it really stop" questions that `-cmd` does not raise.
//
// ZAP reaches the target only through Sulayi's gateway (ADR-0030), so every
// request it sends passes Sulayi's scope, safety guard, budget and request log.
package zap

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/jaylordibe/sulayi/internal/catalog"
	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// Mode is how much ZAP is allowed to do.
type Mode string

const (
	// ModePassive spiders the target and reports what ZAP's passive rules
	// observe in the responses. Its plan contains no active-scan job, the
	// spider neither submits nor posts forms, and every request it does send
	// passes Sulayi's safety guard, which refuses a state-changing one.
	ModePassive Mode = "passive"
	// ModeActive additionally runs ZAP's active scanner, which sends attack
	// payloads. It is an attack, and it is gated accordingly.
	ModeActive Mode = "active"
)

// Engine is the ZAP integration.
type Engine struct{}

// New returns the ZAP engine.
func New() scanner.Engine { return Engine{} }

// Meta identifies the engine.
func (Engine) Meta() scanner.Meta {
	return scanner.Meta{
		ID:    "zap",
		Title: "ZAP",
		Capabilities: []scanner.Capability{
			scanner.Capability(catalog.Label("CWE-79")),
			scanner.Capability(catalog.Label("CWE-89")),
		},
		Unlocks: "runtime web scanning: injection and cross-site scripting classes Sulayi " +
			"does not test natively",
	}
}

// mode returns the configured mode, defaulting to passive.
//
// Passive is the default because the alternative sends attack traffic, and a
// default that attacks is a default that surprises somebody.
func mode(s scanner.Settings) Mode {
	if strings.EqualFold(s.Extra["mode"], string(ModeActive)) {
		return ModeActive
	}
	return ModePassive
}

// RequiredProfile gates the passive mode at standard, like Nuclei, and the
// active scanner, which sends attack payloads and state-changing requests, at
// aggressive.
//
// Passive is not gated at safe although its plan sends only reads: a spider
// follows every link it finds, and a link can change state with a GET that the
// operator did not list. Under standard the operator has accepted that much.
func (Engine) RequiredProfile(s scanner.Settings) model.Profile {
	if mode(s) == ModeActive {
		return model.ProfileAggressive
	}
	return model.ProfileStandard
}

// Prerequisite: none beyond the target the registry declares.
func (Engine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

// reportFile is the report ZAP writes into its output mount.
const reportFile = "report.json"

// Container paths.
const (
	containerWork = "/zap/wrk"
	planFile      = "plan.yaml"
	homeDir       = "home"
	// localPort is ZAP's own proxy port, moved off the gateway's 8080, which
	// ZAP shares a network namespace with.
	localPort = "8090"
)

// Invocation writes ZAP's automation plan into the workspace and builds the
// run. The plan is built from data, never from text, so a target URL is a
// value in it and cannot add a job.
func (Engine) Invocation(
	t scanner.Target, s scanner.Settings, _ engines.Resolved, w scanner.Workspace,
) (scanner.Invocation, error) {
	if t.BaseURL == "" {
		return scanner.Invocation{}, errors.New("no target URL was given")
	}
	plan, err := buildPlan(t.BaseURL, mode(s), s.Timeout())
	if err != nil {
		return scanner.Invocation{}, err
	}
	if err := os.WriteFile(filepath.Join(w.Dir, planFile), plan, 0o644); err != nil {
		return scanner.Invocation{}, err
	}
	// ZAP keeps its home, database and logs here, inside the workspace that is
	// removed after the run, rather than in the image.
	if err := os.Mkdir(filepath.Join(w.Dir, homeDir), 0o777); err != nil {
		return scanner.Invocation{}, err
	}
	_ = os.Chmod(filepath.Join(w.Dir, homeDir), 0o777)

	host, port := splitProxy(scanner.GatewayProxyURL)
	args := []string{
		"-cmd", "-silent",
		"-dir", containerWork + "/" + homeDir,
		"-port", localPort,
		// Every connection ZAP makes goes to the gateway.
		"-config", "network.connection.httpProxy.enabled=true",
		"-config", "network.connection.httpProxy.host=" + host,
		"-config", "network.connection.httpProxy.port=" + port,
		"-config", "start.checkForUpdates=false",
		"-config", "start.dayLastChecked=" + "2099-01-01",
		"-autorun", containerWork + "/" + planFile,
	}
	return scanner.Invocation{
		Run: container.RunSpec{
			Entrypoint:   "/zap/zap.sh",
			Args:         args,
			Mounts:       []container.Mount{{Source: w.Dir, Target: containerWork}},
			ReadOnlyRoot: true,
			Tmpfs:        []string{"/tmp"},
		},
		Provenance: scanner.Provenance{
			RuleSource: "ZAP's rules as bundled in the pinned image; " + string(mode(s)) + " mode",
		},
	}, nil
}

func splitProxy(u string) (string, string) {
	hostport := strings.TrimPrefix(u, "http://")
	i := strings.LastIndex(hostport, ":")
	return hostport[:i], hostport[i+1:]
}

// buildPlan writes ZAP's automation plan: spider, wait for passive rules, the
// active scanner in active mode only, then the report.
func buildPlan(target string, m Mode, timeout time.Duration) ([]byte, error) {
	minutes := int(timeout / time.Minute)
	spider := minutes / 3
	if spider < 1 {
		spider = 1
	}
	active := minutes - spider - 2
	if active < 1 {
		active = 1
	}
	jobs := []map[string]any{
		{"type": "spider", "parameters": map[string]any{
			"context": "sulayi", "url": target, "maxDuration": spider,
			// Forms are neither submitted nor posted: the spider reads.
			"processForm": false, "postForm": false,
		}},
		{"type": "passiveScan-wait", "parameters": map[string]any{"maxDuration": 5}},
	}
	if m == ModeActive {
		jobs = append(jobs, map[string]any{"type": "activeScan", "parameters": map[string]any{
			"context": "sulayi", "maxScanDurationInMins": active,
		}})
	}
	jobs = append(jobs, map[string]any{"type": "report", "parameters": map[string]any{
		"template": "traditional-json", "reportDir": containerWork, "reportFile": reportFile,
	}})
	plan := map[string]any{
		"env": map[string]any{
			"contexts": []map[string]any{{
				"name": "sulayi", "urls": []string{target},
				"includePaths": []string{regexp.QuoteMeta(strings.TrimRight(target, "/")) + ".*"},
			}},
			"parameters": map[string]any{"failOnError": true, "failOnWarning": false,
				"progressToStdout": false},
		},
		"jobs": jobs,
	}
	return yaml.Marshal(plan)
}

// report is the subset of ZAP's JSON report this integration reads.
type report struct {
	Site []struct {
		Name   string `json:"@name"`
		Alerts []struct {
			PluginID   string `json:"pluginid"`
			AlertRef   string `json:"alertRef"`
			Name       string `json:"name"`
			Alert      string `json:"alert"`
			RiskCode   string `json:"riskcode"`
			Confidence string `json:"confidence"`
			RiskDesc   string `json:"riskdesc"`
			Desc       string `json:"desc"`
			CWEID      string `json:"cweid"`
			WASCID     string `json:"wascid"`
			Instances  []struct {
				URI      string `json:"uri"`
				Method   string `json:"method"`
				Param    string `json:"param"`
				Evidence string `json:"evidence"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// riskName maps ZAP's numeric risk code to its own label.
//
// This is not a translation into Sulayi's scale — it is ZAP's own vocabulary,
// which the report happens to encode as a number. "3" and "High" are the same
// statement by ZAP; neither is a statement by Sulayi.
func riskName(code string) string {
	switch strings.TrimSpace(code) {
	case "3":
		return "High"
	case "2":
		return "Medium"
	case "1":
		return "Low"
	case "0":
		return "Informational"
	}
	return strings.TrimSpace(code)
}

// confidenceName maps ZAP's numeric confidence to its own label.
func confidenceName(code string) string {
	switch strings.TrimSpace(code) {
	case "4":
		return "Confirmed"
	case "3":
		return "High"
	case "2":
		return "Medium"
	case "1":
		return "Low"
	case "0":
		return "False Positive"
	}
	return strings.TrimSpace(code)
}

// Normalize reads ZAP's JSON report.
func (Engine) Normalize(
	stdout []byte, w scanner.Workspace, p scanner.Provenance, s scanner.Settings,
) (scanner.Normalized, error) {
	raw, err := scanner.ReadOutput(w, reportFile)
	if err != nil {
		return scanner.Normalized{}, fmt.Errorf("ZAP wrote no report: %v", err)
	}

	var rep report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return scanner.Normalized{}, fmt.Errorf("the ZAP report is not readable JSON: %w", err)
	}

	var out scanner.Normalized
	for _, site := range rep.Site {
		for _, a := range site.Alerts {
			id := firstNonEmpty(a.AlertRef, a.PluginID)
			if id == "" {
				continue
			}
			name := firstNonEmpty(a.Name, a.Alert)
			// One observation per instance: a parameter is what makes an alert
			// actionable, and collapsing instances would lose it.
			if len(a.Instances) == 0 {
				out.Observations = append(out.Observations, scanner.Observation{
					RuleID: id, RuleName: name, Location: site.Name,
					SourceSeverity:   riskName(a.RiskCode),
					SourceConfidence: confidenceName(a.Confidence),
					References:       refs(a.CWEID, a.WASCID),
					Detail:           detail(name, a.Desc),
				})
				continue
			}
			for _, inst := range a.Instances {
				out.Observations = append(out.Observations, scanner.Observation{
					RuleID: id, RuleName: name,
					Location:  firstNonEmpty(inst.URI, site.Name),
					Parameter: inst.Param,
					// ZAP's own risk and confidence, verbatim. ZAP's four risks
					// and five confidences do not map onto Sulayi's scales and
					// are not converted (ADR-0005).
					SourceSeverity:   riskName(a.RiskCode),
					SourceConfidence: confidenceName(a.Confidence),
					References:       refs(a.CWEID, a.WASCID),
					Detail:           detail(name, a.Desc),
					// Evidence is the matched fragment of a target response. It
					// is target-controlled, so the caller sanitizes and redacts
					// it before anything is persisted.
					Evidence: inst.Evidence,
				})
			}
		}
	}

	// A passive run claims nothing. ZAP's passive rules observe responses; they
	// do not send the payloads that would establish whether an injection is
	// exploitable. Claiming the class because the executable ran is precisely
	// the inference the coverage account exists to prevent.
	if mode(s) == ModeActive {
		out.Covered = Engine{}.Meta().Capabilities
	}
	out.Limitations = []string{
		"ZAP's spider reaches what it can find by following links from the target URL; a " +
			"route nothing links to was not scanned by it",
		"ZAP runs unauthenticated: its requests go through Sulayi's gateway as the anonymous " +
			"identity, so anything reachable only when signed in was not scanned by it",
	}
	if mode(s) == ModePassive {
		out.Limitations = append(out.Limitations, PassiveOnlyLimitation)
	}
	sort.Strings(out.Limitations)
	return out, nil
}

// PassiveOnlyLimitation names what a passive run did not do.
//
// It is a separate exported statement because "ZAP ran" and "injection was
// assessed" are different claims, and a passive run only supports the first.
const PassiveOnlyLimitation = "ZAP ran in passive mode, so its active scanner did not run and " +
	"injection and cross-site scripting were NOT assessed by it. Set engines.zap.mode to active, " +
	"under the aggressive profile, to test those"

func detail(name, desc string) string {
	d := "ZAP reported " + name
	if desc = strings.TrimSpace(desc); desc != "" {
		d += ". " + desc
	}
	return d
}

func refs(cwe, wasc string) []string {
	var out []string
	if c := strings.TrimSpace(cwe); c != "" && c != "-1" && c != "0" {
		out = append(out, "CWE-"+c)
	}
	if c := strings.TrimSpace(wasc); c != "" && c != "-1" && c != "0" {
		out = append(out, "WASC-"+c)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
