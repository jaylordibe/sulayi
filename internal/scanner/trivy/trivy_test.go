package trivy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// The shape `trivy fs --format json` writes (schema version 2), trimmed.
const sample = `{"SchemaVersion":2,"Results":[
 {"Target":"/src/package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[
  {"VulnerabilityID":"CVE-2022-24999","PkgName":"qs","InstalledVersion":"6.5.2","FixedVersion":"6.5.3",
   "Severity":"HIGH","Title":"qs: prototype poisoning","CweIDs":["CWE-1321"]}]},
 {"Target":"/src/Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
  {"ID":"DS002","AVDID":"AVD-DS-0002","Title":"Image user should not be 'root'","Message":"Specify a non-root user",
   "Severity":"HIGH","Status":"FAIL","CauseMetadata":{"StartLine":3}},
  {"ID":"DS001","AVDID":"AVD-DS-0001","Title":"passing","Severity":"LOW","Status":"PASS"}]}]}`

func TestNormalizeKeepsTrivysVocabularyAndDropsPasses(t *testing.T) {
	n, err := Engine{}.Normalize([]byte(sample), scanner.Workspace{}, scanner.Provenance{RuleSource: "trivy-db sha256:x"}, scanner.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Observations) != 2 {
		t.Fatalf("observations = %d, want the vulnerability and the failing check only", len(n.Observations))
	}
	v := n.Observations[0]
	if v.SourceSeverity != "HIGH" || v.RuleID != "CVE-2022-24999" {
		t.Errorf("vulnerability = %+v", v)
	}
	if strings.Contains(v.Location, "/src") || !strings.Contains(v.Location, "package-lock.json") {
		t.Errorf("location carries the container path or loses the file: %q", v.Location)
	}
	if !slices.Contains(v.References, "CWE-1321") {
		t.Errorf("references = %v", v.References)
	}
	if m := n.Observations[1]; m.RuleID != "AVD-DS-0002" || m.Location != "Dockerfile:3" {
		t.Errorf("misconfiguration = %+v", m)
	}
	if !strings.Contains(strings.Join(n.Limitations, " "), "trivy-db sha256:x") {
		t.Errorf("the database that was matched against is not stated: %v", n.Limitations)
	}
}

// An unreadable or unexpected document is a failure, never a clean result.
func TestUnreadableOutputIsAnError(t *testing.T) {
	for _, body := range []string{"", "{not json", `{"SchemaVersion":3,"Results":[]}`} {
		if _, err := (Engine{}).Normalize([]byte(body), scanner.Workspace{}, scanner.Provenance{}, scanner.Settings{}); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

// Trivy runs offline: nothing it is given can update a database, check for a
// new version or send telemetry, and it reads everything read-only.
func TestInvocationIsOfflineAndReadOnly(t *testing.T) {
	inv, err := Engine{}.Invocation(scanner.Target{SourceRoot: t.TempDir()}, scanner.Settings{},
		engines.Resolved{DatabaseDir: t.TempDir()}, scanner.Workspace{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--skip-db-update", "--skip-java-db-update", "--skip-check-update",
		"--offline-scan", "--skip-version-check", "--disable-telemetry"} {
		if !slices.Contains(inv.Run.Args, flag) {
			t.Errorf("the invocation omits %s", flag)
		}
	}
	if !inv.Run.ReadOnlyRoot {
		t.Error("the root filesystem is writable")
	}
	for _, m := range inv.Run.Mounts {
		if !m.ReadOnly {
			t.Errorf("%s is mounted writable", m.Target)
		}
	}
	if _, err := (Engine{}).Invocation(scanner.Target{SourceRoot: t.TempDir()}, scanner.Settings{},
		engines.Resolved{}, scanner.Workspace{}); err == nil {
		t.Error("Trivy was invoked with no database")
	}
}

func TestReadsOnlyAndClaimsItsClasses(t *testing.T) {
	if got := (Engine{}).RequiredProfile(scanner.Settings{}); got != model.ProfileSafe {
		t.Errorf("required profile = %s; Trivy sends the target nothing", got)
	}
	b, _ := json.Marshal(Engine{}.Meta().Capabilities)
	if !strings.Contains(string(b), "CWE-1395") {
		t.Errorf("capabilities = %s", b)
	}
}

// A class is claimed only when Trivy saw something of that kind.
func TestNothingRecognisedCoversNothing(t *testing.T) {
	n, err := Engine{}.Normalize([]byte(`{"SchemaVersion":2,"Results":[]}`), scanner.Workspace{}, scanner.Provenance{}, scanner.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Covered) != 0 {
		t.Errorf("an empty scan claimed %v", n.Covered)
	}
	if !strings.Contains(strings.Join(n.Limitations, " "), "no dependency manifest") {
		t.Errorf("the reason dependencies were not assessed is missing: %v", n.Limitations)
	}
	full, err := Engine{}.Normalize([]byte(sample), scanner.Workspace{}, scanner.Provenance{}, scanner.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(full.Covered) != 2 {
		t.Errorf("covered = %v, want both classes", full.Covered)
	}
}

func TestTheSeverityFilterIsPassedOrRefused(t *testing.T) {
	r := engines.Resolved{DatabaseDir: t.TempDir()}
	inv, err := Engine{}.Invocation(scanner.Target{SourceRoot: t.TempDir()},
		scanner.Settings{Severity: []string{"high", "critical"}}, r, scanner.Workspace{})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.Index(inv.Run.Args, "--severity"); i < 0 || inv.Run.Args[i+1] != "HIGH,CRITICAL" ||
		inv.Run.Args[len(inv.Run.Args)-1] != "/src" {
		t.Errorf("args = %v", inv.Run.Args)
	}
	if _, err := (Engine{}).Invocation(scanner.Target{SourceRoot: t.TempDir()},
		scanner.Settings{Severity: []string{"--debug"}}, r, scanner.Workspace{}); err == nil {
		t.Error("a severity that is not Trivy's was passed through")
	}
}
