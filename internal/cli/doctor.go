package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jaylordibe/sulayi/internal/browser"
	"github.com/jaylordibe/sulayi/internal/config"
	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/gateway"
	"github.com/jaylordibe/sulayi/internal/identity"
	"github.com/jaylordibe/sulayi/internal/store"
)

// engineTool describes an optional external engine.
//
// Nothing here is bundled and nothing is required. An absent engine is reported
// as an explicit gap rather than silently reducing what a run covers.
type engineTool struct {
	name    string
	binary  string
	unlocks string
	status  string
}

func newDoctorCommand(stdout, stderr io.Writer) *cobra.Command {
	var configPath, envFile string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Report what is available and what each missing piece would unlock",
		RunE: func(cmd *cobra.Command, args []string) error {
			fmt.Fprintf(stdout, "sulayi %s (%s/%s, %s)\n\n",
				resolveVersion(), runtime.GOOS, runtime.GOARCH, runtime.Version())

			fmt.Fprintln(stdout, "Core")
			fmt.Fprintf(stdout, "  %-22s %s\n", "specification ingest", "available (OpenAPI 3.x)")
			fmt.Fprintf(stdout, "  %-22s %s\n", "declared-auth check", "available")
			if store.PermissionsEnforced() {
				fmt.Fprintf(stdout, "  %-22s %s\n", "file permissions", "enforced (owner-only)")
			} else {
				fmt.Fprintf(stdout, "  %-22s %s\n", "file permissions", "NOT enforced on this platform")
			}

			reportBrowser(stdout, configPath)

			reportIdentities(stdout, configPath, envFile)

			reportEngines(cmd.Context(), stdout, configPath)

			fmt.Fprintln(stdout, "\nOther optional tools (none are bundled; none are required)")
			tools := []engineTool{
				{name: "Hadrian", binary: "hadrian", unlocks: "multi-identity authorization testing (not integrated)"},
			}
			for i := range tools {
				if _, err := exec.LookPath(tools[i].binary); err == nil {
					tools[i].status = "found"
				} else {
					tools[i].status = "not found"
				}
				fmt.Fprintf(stdout, "  %-22s %-10s %s\n", tools[i].name, tools[i].status, tools[i].unlocks)
			}

			fmt.Fprintln(stdout, "\nNote: this command changes nothing on this machine. Engines are installed only\n"+
				"by sulayi engines install, and an engine that is absent is reported in every run,\n"+
				"never as a clean result.")
			return nil
		},
	}
	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to sulayi.yaml (default: ./sulayi.yaml if present)")
	cmd.Flags().StringVar(&envFile, "env", "", "credentials file to check, as sulayi attack --env reads it")
	return cmd
}

// reportBrowser says which browser discovery.browser would run, and whether it
// is enabled. It starts nothing.
func reportBrowser(stdout io.Writer, configPath string) {
	fmt.Fprintln(stdout, "\nBrowser (single-page applications; optional)")
	cfg, err := loadConfigIfPresent(configPath)
	enabled := "not enabled (discovery.browser.enabled)"
	if err == nil && cfg.Discovery.Browser.Enabled {
		enabled = "enabled"
	}
	exe, ferr := browser.Find(cfg.Discovery.Browser.Executable)
	if ferr != nil {
		fmt.Fprintf(stdout, "  %-22s %s; %v\n", "browser", enabled, ferr)
		return
	}
	fmt.Fprintf(stdout, "  %-22s %s; would run %s\n", "browser", enabled, exe)
}

// reportIdentities says whether each configured identity's credential can be
// resolved.
//
// It reports availability and location only. A credential value is never
// printed, and neither is its length or a fingerprint of it: `doctor` output is
// pasted into issues and CI logs, which is exactly where a secret must not be.
//
// This deliberately does not contact the target. Checking whether a credential
// is *accepted* is the liveness canary's job during a run; doing it here would
// turn a local diagnostic into an unannounced authenticated request.
func reportIdentities(stdout io.Writer, configPath, envFile string) {
	path := configPath
	if path == "" {
		if _, err := os.Stat("sulayi.yaml"); err != nil {
			return
		}
		path = "sulayi.yaml"
	}

	fmt.Fprintln(stdout, "\nIdentities (from "+path+")")
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stdout, "  %-22s %s\n", "configuration", "could not be read; run a scan for the full error")
		return
	}
	lookup := identity.ProcessEnv
	if envFile != "" {
		creds, err := identity.LoadEnvFile(envFile, cfg.CredentialEnvNames())
		if err != nil {
			fmt.Fprintf(stdout, "  %-22s %v\n", "credentials file", err)
		} else {
			lookup = creds.Lookup
			fmt.Fprintf(stdout, "  %-22s %s (%d referenced name(s) defined, %d other entr(ies) ignored)\n",
				"credentials file", creds.Path(), len(cfg.CredentialEnvNames())-missingIn(creds, cfg.CredentialEnvNames()),
				creds.Ignored)
			for _, w := range creds.Warnings {
				fmt.Fprintf(stdout, "  %-22s warning: %s\n", "", w)
			}
		}
	}
	ids := cfg.IdentityModels()
	if len(ids) == 0 {
		fmt.Fprintf(stdout, "  %-22s %s\n", "none configured",
			"no authenticated control request is possible, so no finding can reach confirmed")
		return
	}
	for _, id := range ids {
		label := id.ID
		if id.Role != "" {
			label += " (" + id.Role + ")"
		}
		if id.Auth.Scheme == identity.SchemeLogin && id.Auth.Login != nil {
			method, _, _, _ := id.LoginRequest(cfg.Target.BaseURL)
			status := "login fields configured"
			for _, f := range id.Auth.Login.Fields {
				if f.FromPreflight != "" {
					continue
				}
				if _, rerr := f.Source.ResolveWith(lookup); rerr != nil {
					status = "login field " + f.Name + " unavailable: " + rerr.Error()
					break
				}
			}
			fmt.Fprintf(stdout, "  %-22s %s (login %s %s; doctor does not sign in)\n", label, status,
				method, id.Auth.Login.Path)
			if !id.Live.Configured() {
				fmt.Fprintf(stdout, "  %-22s %s\n", "",
					"no liveness canary; an expired session could not be detected or recovered")
			}
			continue
		}
		status := "credential source configured"
		if _, rerr := id.Auth.Credential.ResolveWith(lookup); rerr != nil {
			status = "credential unavailable: " + rerr.Error()
		}
		fmt.Fprintf(stdout, "  %-22s %s (%s)\n", label, status, id.Auth.Credential.Describe())
		if !id.Live.Configured() {
			fmt.Fprintf(stdout, "  %-22s %s\n", "",
				"no liveness canary; an expiry during a run could not be detected")
		}
	}
}

// reportEngines says which container runtime would run engines, and each
// engine's installation and configured state. It installs and pulls nothing.
func reportEngines(ctx context.Context, stdout io.Writer, configPath string) {
	if ctx == nil {
		ctx = context.Background()
	}
	fmt.Fprintln(stdout, "\nExternal engines (optional; containers with no network of their own)")
	cfg, _ := loadConfigIfPresent(configPath)
	configured := map[string]string{}
	for _, r := range registeredEngines(cfg) {
		state := "automatic"
		switch {
		case r.Settings.Required():
			state = "required"
		case r.Settings.Disabled():
			state = "disabled"
		}
		configured[r.Engine.Meta().ID] = state
	}
	reg, err := engines.Load()
	if err != nil {
		fmt.Fprintf(stdout, "  registry               %v\n", err)
		return
	}
	home, err := engines.DefaultHome()
	if err != nil {
		fmt.Fprintf(stdout, "  engines directory      %v\n", err)
		return
	}
	rt, err := container.Detect(ctx, cfg.Engines.Runtime)
	if err != nil {
		fmt.Fprintf(stdout, "  %-22s none usable: %v\n", "container runtime", err)
		fmt.Fprintln(stdout, "  Every engine is unavailable; native checks are unaffected. Install Docker or\n"+
			"  Podman, then run sulayi engines install all.")
		return
	}
	defer rt.Close()
	fmt.Fprintf(stdout, "  %-22s %s (%s)\n", "container runtime", rt.Describe(), rt.Platform)
	fmt.Fprintf(stdout, "  %-22s %s\n", "engines directory", home.Dir)
	switch present, perr := rt.ImagePresent(ctx, gateway.Image); {
	case gateway.Image == "":
		fmt.Fprintf(stdout, "  %-22s none in this build: target-facing engines (nuclei, zap, schemathesis) are unavailable\n", "gateway")
	case perr != nil:
		fmt.Fprintf(stdout, "  %-22s %s: %v\n", "gateway", gateway.Image, perr)
	case !present:
		fmt.Fprintf(stdout, "  %-22s %s is not present, so target-facing engines (nuclei, zap, schemathesis) are unavailable\n",
			"gateway", gateway.Image)
	default:
		fmt.Fprintf(stdout, "  %-22s %s (its isolation is checked at the start of every run that uses it)\n",
			"gateway", gateway.Image)
	}
	var buf strings.Builder
	writeStatus(ctx, &buf, rt, reg, home)
	for _, line := range strings.Split(strings.TrimRight(buf.String(), "\n"), "\n") {
		id := strings.Fields(line + " -")[0]
		if state, ok := configured[id]; ok {
			line += "  [" + state + "]"
		}
		fmt.Fprintln(stdout, "  "+line)
	}
}

// loadConfigIfPresent reads the configuration when one exists.
func loadConfigIfPresent(configPath string) (config.Config, error) {
	path := configPath
	if path == "" {
		if _, err := os.Stat("sulayi.yaml"); err != nil {
			return config.Config{}, err
		}
		path = "sulayi.yaml"
	}
	return config.Load(path)
}

// wrapIndented breaks text into lines of at most width characters, each
// prefixed with indent.
func wrapIndented(text string, width int, indent string) string {
	var b strings.Builder
	line := ""
	for _, w := range strings.Fields(text) {
		if line != "" && len(line)+1+len(w) > width {
			b.WriteString(indent + line + "\n")
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" {
		b.WriteString(indent + line + "\n")
	}
	return b.String()
}
