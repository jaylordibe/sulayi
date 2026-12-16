package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jaylordibe/sulayi/internal/adapter"
	"github.com/jaylordibe/sulayi/internal/browser"
	"github.com/jaylordibe/sulayi/internal/check"
	"github.com/jaylordibe/sulayi/internal/config"
	"github.com/jaylordibe/sulayi/internal/discovery"
	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/identity"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/openapi"
	"github.com/jaylordibe/sulayi/internal/outcome"
	"github.com/jaylordibe/sulayi/internal/record"
	"github.com/jaylordibe/sulayi/internal/redact"
	"github.com/jaylordibe/sulayi/internal/report"
	"github.com/jaylordibe/sulayi/internal/resource"
	"github.com/jaylordibe/sulayi/internal/scanner"
	"github.com/jaylordibe/sulayi/internal/scope"
	"github.com/jaylordibe/sulayi/internal/store"
)

// legacyConfigFile is the configuration file name used before the project was
// renamed to Sulayi. It is recognised only to refuse it with a clear message.
const legacyConfigFile = "appsec.yaml"

func newAttackCommand(stdout, stderr io.Writer) *cobra.Command {
	var (
		configPath string
		specFile   string
		specURL    string
		profile    string
		outputDir  string
		noProbe    bool
		yes        bool
		baseline   string
		envFile    string
		harFile    string
	)

	cmd := &cobra.Command{
		Use:   "attack [target-url]",
		Short: "Assess a target application",
		Long: "Assess an application you own or are explicitly authorized to test.\n\n" +
			"The target URL you supply is the authorization you are giving: Sulayi\n" +
			"will contact that origin and nothing else unless you widen\n" +
			"the scope in sulayi.yaml.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := resolveConfig(configPath, args)
			if err != nil {
				return err
			}
			if specFile != "" {
				cfg.Discovery.OpenAPIFile = specFile
				cfg.Discovery.OpenAPIURL = ""
			}
			if specURL != "" {
				cfg.Discovery.OpenAPIURL = specURL
				cfg.Discovery.OpenAPIFile = ""
			}
			if profile != "" {
				cfg.Assessment.Profile = profile
			}
			if outputDir != "" {
				cfg.Output.Dir = outputDir
			}
			if noProbe {
				no := false
				cfg.Discovery.ProbeWellKnownPaths = &no
			}
			if baseline != "" {
				cfg.Policy.Baseline = baseline
			}
			if err := cfg.Validate(); err != nil {
				return fail(ExitUsage, "%v", err)
			}
			if cfg.Profile() == model.ProfileAggressive {
				if err := confirmAggressive(cfg, yes, stderr); err != nil {
					return err
				}
			}
			// The credentials file is read before anything else happens, so a
			// file that must not be used stops the run before a request is sent
			// or a run directory exists.
			var creds *identity.EnvFile
			if envFile != "" {
				creds, err = identity.LoadEnvFile(envFile, cfg.CredentialEnvNames())
				if err != nil {
					return fail(ExitUsage, "%v", err)
				}
				for _, w := range creds.Warnings {
					fmt.Fprintf(stderr, "sulayi: warning: %s\n", w)
				}
			}
			// A browser recording is read here and reduced to methods and paths;
			// nothing else from it is kept, and nothing in it is ever sent.
			var har *discovery.HARResult
			if harFile != "" {
				data, err := readBounded(harFile, discovery.MaxHARBytes)
				if err != nil {
					return fail(ExitUsage, "cannot read the HAR file %s: %v", harFile, err)
				}
				parsed, err := discovery.ParseHAR(data, cfg.Target.BaseURL)
				if err != nil {
					return fail(ExitUsage, "%s: %v", harFile, err)
				}
				har = &parsed
			}
			return runScan(cmd.Context(), cfg, creds, har, nil, stdout, stderr)
		},
	}

	cmd.Flags().StringVarP(&configPath, "config", "c", "", "path to sulayi.yaml (default: ./sulayi.yaml if present)")
	cmd.Flags().StringVar(&specFile, "spec", "", "path to an OpenAPI document on disk")
	cmd.Flags().StringVar(&specURL, "spec-url", "", "URL of an OpenAPI document served by the target")
	cmd.Flags().StringVar(&profile, "profile", "", "safety profile: safe, standard (default), aggressive")
	cmd.Flags().StringVarP(&outputDir, "output", "o", "", "run output directory (default: .sulayi)")
	cmd.Flags().BoolVar(&noProbe, "no-probe", false, "do not probe well-known specification paths")
	cmd.Flags().StringVar(&harFile, "har", "", "browser recording (HAR) of the application, used only "+
		"to discover its routes: nothing in it is replayed or stored")
	cmd.Flags().StringVar(&envFile, "env", "", "credentials file of NAME=value lines; only the names "+
		"sulayi.yaml references are read, and none is exported to child processes")
	cmd.Flags().StringVar(&baseline, "baseline", "", "report.json of an earlier, accepted run: findings "+
		"it already reported do not fail this one")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the aggressive-profile confirmation prompt; "+
		"needed when there is no terminal. It changes nothing else")
	return cmd
}

// resolveConfig loads sulayi.yaml if present, then applies the positional target.
//
// The URL the operator typed is treated as the authorization they granted: the
// target's own origin is always in scope, and loopback targets enable private
// addressing automatically. Requiring a config file before a first scan would
// make the documented first command fail.
func resolveConfig(configPath string, args []string) (config.Config, error) {
	cfg := config.Default()

	path := configPath
	if path == "" {
		if _, err := os.Stat("sulayi.yaml"); err == nil {
			path = "sulayi.yaml"
		} else if _, err := os.Stat(legacyConfigFile); err == nil {
			// Running with defaults would silently drop the operator's scope,
			// exclusions and identities, so a configuration under the old name
			// stops the run rather than being ignored.
			return config.Config{}, fail(ExitUsage,
				"found %s but no sulayi.yaml.\n\n"+
					"  This project was renamed to Sulayi. Rename the file to sulayi.yaml and\n"+
					"  set apiVersion: %s, or pass it explicitly with --config.",
				legacyConfigFile, config.CurrentAPIVersion)
		}
	}
	if path != "" {
		loaded, err := config.Load(path)
		if err != nil {
			return config.Config{}, fail(ExitUsage, "%v", err)
		}
		cfg = loaded
	}

	declared := withScheme(cfg.Target.BaseURL)
	if len(args) == 1 {
		cfg.Target.BaseURL = args[0]
	}
	if cfg.Target.BaseURL == "" {
		return config.Config{}, fail(ExitUsage,
			"no target given.\n\n  Try:  sulayi attack http://localhost:3000\n"+
				"  Or:   sulayi init    (to create a sulayi.yaml)")
	}
	cfg.Target.BaseURL = withScheme(cfg.Target.BaseURL)
	// target.disposable declares the target the file names disposable, not
	// whatever URL is typed next to it: a configuration for a staging copy must
	// not make a production URL on the command line eligible for aggressive
	// testing.
	if cfg.Target.Disposable && !sameOrigin(declared, cfg.Target.BaseURL) {
		cfg.Target.Disposable = false
	}
	// The URL the operator typed is the authorization they granted, so a loopback
	// target enables private addressing. A configuration file that already said
	// so is unaffected; one that said nothing gets the convenience.
	if isLoopbackTarget(cfg.Target.BaseURL) {
		cfg.Scope.AllowPrivateAddresses = true
	}
	return cfg, nil
}

// withScheme defaults a target given without a scheme to http.
func withScheme(raw string) string {
	if raw != "" && !strings.Contains(raw, "://") {
		return "http://" + raw
	}
	return raw
}

// sameOrigin reports whether two URLs have the same origin. A URL whose origin
// cannot be established matches nothing.
func sameOrigin(a, b string) bool {
	oa, errA := scope.ParseOrigin(a)
	ob, errB := scope.ParseOrigin(b)
	return errA == nil && errB == nil && oa == ob
}

// isLoopbackTarget reports whether the operator typed a loopback address.
//
// It parses the host as an address rather than matching a string prefix. A
// prefix test would treat an attacker-registrable name such as
// "127.0.0.1.nip.io" as loopback and silently enable private addressing for the
// entire run — overriding whatever the configuration said, and opening exactly
// the internal-service access the scope policy exists to prevent.
func isLoopbackTarget(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		// A name, not an address. Names are never assumed to be loopback: the
		// name is not the address it resolves to.
		return false
	}
	return addr.IsLoopback()
}

// runFocused runs an assessment narrowed to one finding's recipe.
func runFocused(ctx context.Context, cfg config.Config, creds *identity.EnvFile, f *focus,
	stdout, stderr io.Writer) error {
	return runScan(ctx, cfg, creds, nil, f, stdout, stderr)
}

func runScan(ctx context.Context, cfg config.Config, creds *identity.EnvFile, har *discovery.HARResult,
	f *focus, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// The duration limit bounds the whole assessment, discovery included.
	// Restoring a fixture is deliberately outside it: that runs on its own
	// short, bounded context so that running out of time cannot be the reason
	// data is left modified.
	ctx, cancelDeadline := context.WithTimeout(ctx,
		time.Duration(cfg.Assessment.MaxDurationMinutes)*time.Minute)
	defer cancelDeadline()
	now := time.Now
	runID := newRunID(now())

	policy, err := cfg.ScopePolicy()
	if err != nil {
		return fail(ExitUsage, "%v", err)
	}
	// The baseline is read before anything is sent, so a wrong path stops the
	// run rather than letting every finding count as new.
	base, err := loadBaseline(cfg.Policy.Baseline)
	if err == nil {
		err = base.forTarget(cfg.Target.BaseURL)
	}
	if err != nil {
		return fail(ExitUsage, "%v", err)
	}
	red := redact.New()

	// The run directory is created before the first request, so evidence can be
	// written as it is captured and the request log covers discovery as well as
	// the assessment.
	run, err := store.Create(cfg.Output.Dir, runID, now())
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	if err := run.WriteFingerprintKey(red.FingerprintKey()); err != nil {
		return fail(ExitInternal, "%v", err)
	}

	// The guard is built from the same validated profile the plan uses, and the
	// engine refuses to run if the two ever disagree.
	guard, err := httpx.NewGuard(cfg.Profile(), cfg.Assessment.StateChangingOperations)
	if err != nil {
		return fail(ExitUsage, "%v", err)
	}

	client, err := httpx.New(httpx.Options{
		Policy:            policy,
		Redactor:          red,
		Timeout:           time.Duration(cfg.Assessment.TimeoutSeconds) * time.Second,
		MaxBodyBytes:      httpx.DefaultMaxBodyBytes,
		Now:               now,
		RequestsPerSecond: cfg.Assessment.RequestsPerSecond,
		MaxRequests:       cfg.Assessment.MaxRequests,
		CleanupAllowance:  cleanupAllowance(cfg),
		Guard:             guard,
		Audit: func(r httpx.AuditRecord) error {
			return run.LogRequest(store.RequestLogEntry{
				Seq: r.Seq, Time: r.Time, Method: r.Method, URL: r.URL, Identity: r.Identity,
				Source: r.Source, Cleanup: r.Cleanup, Outcome: r.Outcome, Reason: r.Reason, Status: r.Status,
				ElapsedMs: r.Elapsed.Milliseconds(),
			})
		},
	})
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	defer client.Close()

	if cfg.Scope.AllowPrivateAddresses {
		fmt.Fprintf(stderr, "sulayi: scope: %s (private addresses permitted for this target)\n", cfg.Target.BaseURL)
	}
	if !store.PermissionsEnforced() {
		fmt.Fprintln(stderr,
			"sulayi: warning: this platform does not enforce owner-only file permissions, "+
				"so the run directory may be readable by other users")
	}

	// A specification is one source of surface, not a requirement: adapters,
	// a browser recording and the crawler each find routes without one.
	// A verification run's surface is the one operation its recipe names;
	// nothing is discovered (ADR-0024).
	var surface engine.Surface
	var browserExe string
	if f != nil {
		surface = focusSurface(cfg, f.recipe)
	} else {
		if cfg.Discovery.Browser.Enabled {
			// Found before any request is sent: an operator who enabled the
			// browser and has none learns that now, not in a report.
			if browserExe, err = browser.Find(cfg.Discovery.Browser.Executable); err != nil {
				return fail(ExitUsage, "%v", err)
			}
		}
		specOptional := len(cfg.AdapterSpecs()) > 0 || har != nil || cfg.CrawlEnabled() ||
			cfg.Discovery.Browser.Enabled
		surface, err = discover(ctx, cfg, client, now, specOptional)
		if err != nil {
			return fail(ExitAborted, "discovery failed: %v", err)
		}
		// The run goes on without the specification it may have been meant
		// to use; the operator hears it now, not only in the report.
		for _, w := range surface.Warnings {
			if strings.HasPrefix(w, unparsedGuessedDocument) {
				fmt.Fprintf(stderr, "sulayi: warning: %s\n", w)
			}
		}
	}

	// Framework adapters run before planning, because their whole purpose is to
	// change what the plan knows. They are opt-in: nothing here executes unless
	// the operator named an adapter.
	var merged adapter.MergeResult
	if specs := cfg.AdapterSpecs(); len(specs) > 0 {
		collected := adapter.Collect(ctx, specs, adapter.Options{
			Trust: cfg.AdapterTrust(),
			// This tool's own identity credentials can never reach an adapter,
			// whatever the configuration asks for.
			ForbiddenEnv: cfg.CredentialEnvNames(),
			Now:          now,
		})
		for _, f := range collected.Failures {
			fmt.Fprintf(stderr, "sulayi: %s\n", f)
		}
		merged = adapter.MergeInto(surface.Operations, collected.Documents, func() model.Source {
			return model.Source{ObservedAt: now()}
		})
		surface.Operations = merged.Operations
		surface.AdapterFailures = collected.Failures
		surface.AdapterLimitations = append(merged.Limitations, collected.Limitations...)
		surface.AdapterMerges = merged.Merges
		surface.AdapterUnmatched = merged.UnmatchedOperations

		// Operations an adapter found that the specification does not document
		// are surface beyond the specification with a method and an oracle:
		// the adapter read the routing table, so nothing has to be invented to
		// assess them. This is the one narrow case where discovered surface is
		// genuinely testable, and it is still a switch, because it means
		// requesting routes the operator may not have known were there.
		// With no specification, the adapter's routing table is the surface.
		if len(merged.DiscoveredOperations) > 0 && (cfg.AssessAdapterDiscovered() || !surface.SpecDerived) {
			// An adapter reports application paths, not URLs; they are served
			// at the target. Without this a check would address a bare path,
			// which scope rightly refuses.
			for i := range merged.DiscoveredOperations {
				if merged.DiscoveredOperations[i].BaseURL == "" {
					merged.DiscoveredOperations[i].BaseURL = cfg.Target.BaseURL
				}
			}
			surface.Operations = append(surface.Operations, merged.DiscoveredOperations...)
			model.SortOperations(surface.Operations)
			for _, op := range merged.DiscoveredOperations {
				surface.AdapterDiscovered = append(surface.AdapterDiscovered, op.ID)
			}
			fmt.Fprintf(stderr, "sulayi: %d operation(s) reported by an adapter are absent from "+
				"the specification and were added to the assessed surface\n",
				len(merged.DiscoveredOperations))
		}

		// Re-grade the oracle: adapter facts may have given operations an
		// expectation the specification did not carry, and the grade must
		// reflect the surface actually being assessed.
		surface.Fidelity = openapi.Grade(surface.Operations)
	}

	// A browser recording adds the requests the application's own front end
	// makes. It is discovery only: its operations are planned and gated like
	// any other, and nothing in it is sent.
	if har != nil {
		surface.HAR = har
		surface.Operations, surface.HARAdded, surface.HARCorroborated =
			discovery.MergeOperations(surface.Operations, har.Operations)
		fmt.Fprintf(stderr, "sulayi: browser recording: %d operation(s), %d new to the surface; "+
			"%d off-origin, %d asset and %d token-bearing entr(ies) left out; nothing in it is replayed\n",
			len(har.Operations), surface.HARAdded, har.OffOrigin, har.Assets, har.Sensitive)
	}

	// Discovery of surface the specification does not describe. It runs after
	// adapters so that a path an adapter already accounted for corroborates
	// that operation rather than appearing as a separate undocumented route.
	// candidates are kept so that the undocumented rows can be recomputed
	// once the crawler and the browser have added operations: a path either
	// of them established is an operation, not an untested undocumented path.
	var candidates []model.PathCandidate
	discoveryRan := false
	if sources := cfg.DiscoverySources(); sources.Any() {
		found := discovery.Run(ctx, discovery.Options{
			Target: cfg.Target.BaseURL,
			Client: client,
			Limits: cfg.DiscoveryLimits(),
			Enable: sources,
			Now:    now,
		})
		candidates, discoveryRan = found.Candidates, true
		surface.DiscoveryAttempts = found.Attempts
		surface.DiscoveryIncomplete = found.Incomplete
		surface.DiscoveryLimitations = found.Limitations
		surface.DiscoveryRequests = found.Requests
		surface.DiscoveryBytes = found.Bytes
		if found.Incomplete {
			fmt.Fprintln(stderr, "sulayi: discovery stopped at a budget, so the discovered "+
				"surface below is a floor rather than a total")
		}
	}

	// Identities are resolved before any authenticated request is possible, so
	// that every credential is registered with the redactor before an exchange
	// that could carry it is captured. Resolution never fails the run: an
	// identity whose credential is missing becomes a blocked ledger row, which
	// is strictly more useful than an error, and far more useful than
	// proceeding anonymously in silence.
	lookup := identity.ProcessEnv
	if creds != nil {
		lookup = creds.Lookup
		fmt.Fprintf(stderr, "sulayi: credentials file %s: %d referenced name(s) read, %d other entr(ies) "+
			"ignored\n", creds.Path(), len(cfg.CredentialEnvNames())-missingIn(creds, cfg.CredentialEnvNames()),
			creds.Ignored)
	}
	models := cfg.IdentityModels()
	// Each login request is registered with the safety guard before it is sent:
	// it is the one state-changing request every profile permits, and only
	// exactly as configured.
	for _, m := range models {
		if method, u, fields, ok := m.LoginRequest(cfg.Target.BaseURL); ok {
			if err := guard.AllowAuthentication(method, u, fields); err != nil {
				return fail(ExitInternal, "%v", err)
			}
		}
	}
	identities := identity.ResolveWith(models, cfg.Target.BaseURL, client, red, lookup)
	identities.SignIn(ctx)
	for _, st := range identities.Statuses() {
		if !st.Usable {
			fmt.Fprintf(stderr, "sulayi: identity %s: credential unavailable from %s (%s); "+
				"no authenticated control request will be made\n", st.ID, st.Source, st.Problem)
		}
		for _, w := range st.Warnings {
			fmt.Fprintf(stderr, "sulayi: identity %s: warning: %s\n", st.ID, w)
		}
	}

	// The crawler runs once identities are signed in, as the anonymous caller
	// and then as each usable identity: what only a signed-in user can reach
	// is exactly the surface an authorization test needs. Every request it
	// makes goes through the same client — scope, the safety guard, the budget
	// and the request log — and an identity's through its bound control.
	if cfg.CrawlEnabled() {
		pages, depth := cfg.CrawlLimits()
		skip := func(p string) bool {
			u := strings.TrimRight(cfg.Target.BaseURL, "/") + p
			return model.LooksLikeAuthRoute(p) || guard.StateChanging(http.MethodGet, u) ||
				model.Operation{Method: http.MethodGet, PathTemplate: p}.MatchesAnyID(cfg.Assessment.ExcludeOperations)
		}
		actors := []struct {
			name string
			do   func(ctx context.Context, u string) (model.Exchange, error)
		}{{model.AnonymousIdentity().ID, func(ctx context.Context, u string) (model.Exchange, error) {
			return client.Do(ctx, httpx.Request{Method: http.MethodGet, URL: u, Header: crawlHeaders()})
		}}}
		for _, ctl := range identities.Controls() {
			if ok, _, _ := ctl.Usable(); !ok {
				continue
			}
			ctl := ctl
			actors = append(actors, struct {
				name string
				do   func(ctx context.Context, u string) (model.Exchange, error)
			}{ctl.ID(), func(ctx context.Context, u string) (model.Exchange, error) {
				return ctl.Do(ctx, http.MethodGet, u, crawlHeaders())
			}})
		}
		for _, a := range actors {
			a := a
			res := discovery.Crawl(ctx, discovery.CrawlOptions{
				Target: cfg.Target.BaseURL, Actor: a.name, MaxPages: pages, MaxDepth: depth, Skip: skip,
				Fetch: func(ctx context.Context, u string) (discovery.Page, bool, error) {
					ex, err := a.do(ctx, u)
					if err != nil {
						return discovery.Page{}, crawlMustStop(ctx, err), err
					}
					return discovery.Page{
						Status: ex.Response.Status, ContentType: ex.Response.HeaderValue("Content-Type"),
						Location: ex.Response.HeaderValue("Location"), Body: ex.Response.Body,
					}, false, nil
				},
			})
			var added int
			surface.Operations, added, _ = discovery.MergeOperations(surface.Operations, res.Operations)
			surface.CrawlAdded += added
			surface.Crawls = append(surface.Crawls, res)
		}
		var found int
		for _, c := range surface.Crawls {
			found += len(c.Operations)
		}
		fmt.Fprintf(stderr, "sulayi: crawl: %d route(s) found as %d actor(s), %d new to the surface\n",
			found, len(surface.Crawls), surface.CrawlAdded)

		// When the crawl was the only way to the target and the target answered
		// none of its requests, the target was unreachable — not an application
		// with nothing on it.
		var answered int
		for _, c := range surface.Crawls {
			answered += c.Responses
		}
		if answered == 0 && len(surface.Operations) == 0 && !surface.SpecDerived {
			return fail(ExitAborted, "the target did not respond to any request, so nothing could be assessed")
		}
	}

	// The browser runs after the crawler, as the same actors: what a
	// single-page application's front end requests as its pages load is the
	// surface the crawler cannot see (ADR-0026).
	if browserExe != "" {
		runBrowser(ctx, cfg, browserExe, client, guard, identities, &surface, stderr)
	}

	if discoveryRan {
		m := discovery.Merge(surface.Operations, candidates)
		surface.Discovered = m.Undocumented
		surface.DiscoveryCorroborated = m.Corroborated
		surface.DiscoveryOffOrigin = m.OffOrigin
		if n := len(m.Undocumented); n > 0 {
			fmt.Fprintf(stderr, "sulayi: discovery found %d path(s) no specification, adapter, crawl or "+
				"browser describes; each is recorded as untested\n", n)
		}
	}

	// A GET route reached by link only while signed in, with no other
	// expectation, is given an inferred one: it is probably meant to be
	// protected. A finding against an inference is never confirmed, and is
	// raised at all only when an anonymous caller receives what the signed-in
	// one did.
	if f == nil {
		surface.Operations, surface.NavigationInferred = inferFromNavigation(surface.Operations)
	}

	// The declared access policy is the oracle for routes no specification
	// describes. It replaces navigation inferences, fills expectations nothing
	// stated, and withdraws — and reports — any it contradicts.
	accessPolicy, err := cfg.AccessPolicy()
	if err != nil {
		return fail(ExitUsage, "%v", err)
	}
	if f == nil {
		surface.Operations, surface.Access = accessPolicy.Apply(surface.Operations)
		for _, c := range surface.Access.Conflicts {
			fmt.Fprintf(stderr, "sulayi: access policy: %s\n", c.Detail)
		}
		surface.Fidelity = openapi.Grade(surface.Operations)
	}

	if len(surface.Operations) == 0 && !surface.SpecDerived {
		fmt.Fprintln(stderr, "sulayi: no operation was found without a specification. Give one with "+
			"--spec, a browser recording with --har, or a framework adapter in sulayi.yaml")
	}

	// One signal set for every check, so an operator-supplied error-code oracle
	// cannot apply to one classification and not another.
	signals := outcome.Signals{
		ErrorCodePointer: cfg.Outcome.ErrorCodePointer,
		DeniedCodes:      cfg.Outcome.DeniedCodes,
		NotFoundCodes:    cfg.Outcome.NotFoundCodes,
	}

	rules, err := cfg.AccessRules()
	if err != nil {
		return fail(ExitUsage, "%v", err)
	}

	// Records are created as each identity before anything is planned, so
	// that what they own is known when the guard is sealed. Each creation and
	// the deletion of what it created are the exact requests the guard is told
	// to permit, and nothing else (ADR-0022). They are removed after the
	// assessment whatever happens to it, including an interrupt.
	created := record.Create(ctx, record.Options{
		Origin:     origin(cfg.Target.BaseURL),
		Recipes:    cfg.RecordRecipes(),
		Identities: identities,
		Guard:      guard,
		Profile:    cfg.Profile(),
		Operations: surface.Operations,
	})
	for _, c := range created {
		if c.Problem != "" {
			fmt.Fprintf(stderr, "sulayi: record %s as %s: %s\n", c.Recipe.Type, c.Owner, c.Problem)
		}
	}
	removed := false
	defer func() {
		if len(created) > 0 && !removed {
			// The run ended before its report: say here what is left behind.
			left := record.Remove(ctx, created, identities, outcome.Signals{
				ErrorCodePointer: cfg.Outcome.ErrorCodePointer,
				DeniedCodes:      cfg.Outcome.DeniedCodes,
				NotFoundCodes:    cfg.Outcome.NotFoundCodes,
			})
			_, incomplete := recordOutcomes(left, nil)
			for _, f := range incomplete {
				fmt.Fprintf(stderr, "sulayi: CLEANUP INCOMPLETE: %s\n", f)
			}
		}
	}()

	fixtures := append(cfg.ResourceFixtures(), record.Fixtures(created, surface.Operations, rules, identities)...)

	checks := nativeChecks(client, signals, fixtures, identities.Primary(), now)
	// A verification run keeps only the check its recipe names.
	if f != nil {
		kept := checks[:0]
		for _, c := range checks {
			if f.keepCheck(c.Metadata().ID) {
				kept = append(kept, c)
			}
		}
		checks = kept
	}
	ownerCheck, roleCheck := resourceChecks(signals, now)
	if f != nil && !strings.HasPrefix(f.recipe.CheckID, "cross-owner-") {
		ownerCheck = nil
	}
	if f != nil && f.recipe.CheckID != check.CrossRoleReadID {
		roleCheck = nil
	}

	if len(fixtures) > 0 && identities.Len() < 2 {
		fmt.Fprintln(stderr, "sulayi: warning: resource fixtures are configured but fewer than two "+
			"identities are; a cross-owner boundary needs an owner and a non-owner, so no "+
			"cross-owner work can run")
	}

	// An operator may name a state-changing operation in the specification's
	// spelling, which is relative to its server URL. The guard sees request
	// URLs, so it is also given the application-absolute spelling of every
	// operation the name matches. Registration closes when planning ends, and
	// comes before the engines run: what they send through the gateway is
	// held to the same list.
	for _, op := range surface.Operations {
		if op.MatchesAnyID(cfg.Assessment.StateChangingOperations) {
			if err := guard.AddStateChangingTemplate(op.Method + " " + op.AbsolutePath()); err != nil {
				return fail(ExitInternal, "%v", err)
			}
		}
	}

	// External engines run before the assessment is assembled, because what
	// they did or did not do changes the coverage account. Each runs in a
	// container pinned by digest, with no network of its own (ADR-0030); an
	// installed engine the plan finds applicable runs unless disabled.
	engineEnv, err := newEngineEnvironment(cfg)
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	defer engineEnv.Close()
	engineOpts := engineEnv.options(runID, newEngineTraffic(client, cfg.Assessment.MaxRequests))
	engineOpts.Redactor = red
	engineOpts.Now = now
	engines := scanner.RunAll(ctx, registeredEngines(cfg), scanner.Target{
		BaseURL:    cfg.Target.BaseURL,
		SourceRoot: cfg.Engines.SourceRoot,
		SpecPath:   cfg.Discovery.OpenAPIFile,
		Profile:    cfg.Profile(),
	}, engineOpts)
	for _, f := range engines.Failures {
		fmt.Fprintf(stderr, "sulayi: %s\n", f)
	}

	// A verification first establishes that the operation still answers, so
	// a route the application has since moved cannot read as fixed.
	var routeGone string
	if f != nil {
		routeGone = f.routeGone(ctx, surface.Operations[0], fixtures, identities, client)
	}

	// Transport security is a property of the origin, assessed once, in every
	// profile: a handshake changes nothing. A verification run re-runs one
	// operation's finding and skips it.
	var origin engine.OriginWork
	if f == nil {
		if o, err := scope.ParseOrigin(cfg.Target.BaseURL); err == nil {
			origin.Coverage, origin.Findings = check.TLSConfiguration(ctx, client, o.String(), now)
		}
	}
	res, err := engine.Run(ctx, engine.Options{
		Origin:                  origin,
		RunID:                   runID,
		Target:                  cfg.Target.BaseURL,
		TargetName:              cfg.Target.Name,
		Profile:                 cfg.Profile(),
		Surface:                 surface,
		Checks:                  checks,
		Environment:             engine.Environment{Name: cfg.Environment.Name, Differences: cfg.Environment.Differences},
		ScopeEntries:            scopeStrings(policy),
		AllowPrivate:            cfg.Scope.AllowPrivateAddresses,
		ExcludeOperations:       cfg.Assessment.ExcludeOperations,
		StateChangingOperations: cfg.Assessment.StateChangingOperations,
		Guard:                   guard,
		ExcludeAuthEndpoints:    cfg.ShouldExcludeAuthEndpoints(),
		Concurrency:             cfg.Assessment.Concurrency,
		RequestsPerSecond:       cfg.Assessment.RequestsPerSecond,
		Identities:              identities,
		Resources:               fixtures,
		ResourceCheck:           ownerCheck,
		RoleRules:               rules,
		RoleCheck:               roleCheck,
		Now:                     now,
		Engines:                 engines,
		EvidenceSink:            run.PutEvidence,
	})
	if err != nil {
		return fail(ExitInternal, "%v", err)
	}
	created = record.Remove(ctx, created, identities, signals)
	removed = true
	res.Records, res.CleanupIncomplete = recordOutcomes(created, res.CleanupIncomplete)
	res.OutOfScopeHosts = policy.OutOfScopeHosts()
	usage := client.Usage()
	res.Requests, res.RequestLimit, res.CleanupRequests = usage.Used, usage.Limit, usage.CleanupUsed
	res.StoppedEarly = stoppedEarly(ctx, cfg, usage, client.Halted(), res)

	if f != nil {
		verdict, detail := f.verdict(res)
		if routeGone != "" && verdict == engine.VerdictFixed {
			verdict, detail = engine.VerdictInconclusive, routeGone
		}
		res.Verification = &engine.Verification{OfRun: f.ofRun, OfFinding: f.ofFinding,
			Ref: report.Ref(f.ofFinding), Verdict: verdict, Detail: detail}
		return persistVerification(res, run, stdout, stderr)
	}
	base.apply(&res)
	return persistAndSummarize(res, run, cfg.Policy, stdout, stderr)
}

// unparsedGuessedDocument opens the warning recorded when a document at a
// well-known path could not be parsed and the run continued without it.
const unparsedGuessedDocument = "a document served at a well-known path could not be parsed"

// discover builds the attack surface.
// When specOptional is true — another source can supply a surface — a missing
// specification is not an error: the run proceeds with what can be observed,
// and says so.
func discover(ctx context.Context, cfg config.Config, client *httpx.Client, now func() time.Time,
	specOptional bool) (engine.Surface, error) {
	var raw []byte
	var source model.Source

	switch {
	case cfg.Discovery.OpenAPIFile != "":
		path := filepath.Clean(cfg.Discovery.OpenAPIFile)
		data, err := os.ReadFile(path)
		if err != nil {
			return engine.Surface{}, fmt.Errorf("cannot read specification: %w", err)
		}
		if len(data) > openapi.MaxDocumentBytes {
			return engine.Surface{}, fmt.Errorf("specification exceeds %d bytes", openapi.MaxDocumentBytes)
		}
		raw = data
		source = openapi.SourceAt(model.SourceOpenAPIFile, path, now())

	case cfg.Discovery.OpenAPIURL != "":
		data, _, err := fetchSpec(ctx, client, cfg.Discovery.OpenAPIURL)
		if err != nil {
			return engine.Surface{}, err
		}
		raw = data
		source = openapi.SourceAt(model.SourceOpenAPIURL, cfg.Discovery.OpenAPIURL, now())

	case cfg.ShouldProbeWellKnownPaths():
		base := strings.TrimRight(cfg.Target.BaseURL, "/")
		// Track whether the probes were refused by scope rather than simply
		// finding nothing. Reporting "no document found" when in fact every
		// request was refused would misdescribe what happened, which is the
		// failure this project exists to prevent.
		var scopeRefusal error
		var parseFailure error
		// Whether the target answered at all. A target that never responds is
		// not one with no specification: every other source would fail the
		// same way, and the run must say it could not reach it.
		var responded bool
		var unreachable error
		for _, p := range openapi.WellKnownPaths() {
			candidate := base + p
			data, contentType, err := fetchSpec(ctx, client, candidate)
			var tooLarge *specTooLargeError
			if errors.As(err, &tooLarge) {
				// A document is there; it cannot be used, and nothing else found
				// would stand in for it.
				return engine.Surface{}, fmt.Errorf("%s: %v", p, tooLarge)
			}
			var status *specStatusError
			if err == nil || errors.As(err, &status) {
				responded = true
			}
			if err != nil {
				var oos *httpx.ErrOutOfScope
				if errors.As(err, &oos) && scopeRefusal == nil {
					scopeRefusal = oos
				} else if !errors.As(err, &status) && unreachable == nil {
					unreachable = err
				}
				continue
			}
			if len(data) == 0 {
				continue
			}
			if _, perr := openapi.Parse(data, cfg.Target.BaseURL, model.Source{}); perr != nil {
				// A single-page application answers every unknown path with its
				// index page. An HTML page at a guessed path that is not a
				// specification is that fallback, not a malformed document, so
				// it is an absence. A valid document served as HTML is still
				// used, and one the operator named is parsed whatever it is.
				if mt, _, _ := mime.ParseMediaType(contentType); mt == "text/html" {
					continue
				}
				// A target serving only a malformed document should be told it
				// was malformed, not that nothing was found.
				if parseFailure == nil {
					parseFailure = fmt.Errorf("%s: %v", p, perr)
				}
				continue
			}
			raw = data
			source = openapi.SourceAt(model.SourceOpenAPIURL, candidate, now())
			break
		}
		if raw == nil && scopeRefusal != nil {
			return engine.Surface{}, fmt.Errorf(
				"every request to the target was refused by the scope policy, so nothing "+
					"was assessed\n\n  %v\n\n"+
					"  This is a refusal, not a clean result. Cloud metadata addresses are\n"+
					"  always denied. To assess a different host, widen scope deliberately:\n"+
					"    scope.include in sulayi.yaml", scopeRefusal)
		}
		if raw == nil && parseFailure != nil && specOptional {
			// A guessed path is not the operator's choice: when other sources
			// can supply the surface, one bad document there costs only itself,
			// and the report says what it was.
			return engine.Surface{Warnings: []string{fmt.Sprintf(unparsedGuessedDocument+
				", so no specification was used and the surface is what framework adapters, a browser "+
				"recording and crawling could observe: %v", parseFailure)}}, nil
		}
		if raw == nil && parseFailure != nil {
			return engine.Surface{}, fmt.Errorf(
				"a document was served at a well-known path but could not be parsed\n\n"+
					"  %v\n\n"+
					"  This is a parse failure, not an absence. Point Sulayi at a valid\n"+
					"  document:\n"+
					"    sulayi attack <target> --spec ./openapi.json", parseFailure)
		}
		if raw == nil && !responded && scopeRefusal == nil && unreachable != nil {
			return engine.Surface{}, fmt.Errorf("the target did not respond to any request, so nothing "+
				"could be assessed: %v", unreachable)
		}
		if raw == nil && specOptional {
			return engine.Surface{Warnings: []string{"no OpenAPI document was found, so the surface is " +
				"what framework adapters, a browser recording and crawling could observe"}}, nil
		}
		if raw == nil {
			return engine.Surface{}, fmt.Errorf(
				"no OpenAPI document found.\n\n" +
					"  Sulayi derives what should be protected from the application's own\n" +
					"  specification. Without one it has no oracle and would be guessing.\n\n" +
					"  Point it at a document:\n" +
					"    sulayi attack <target> --spec ./openapi.json\n" +
					"    sulayi attack <target> --spec-url <target>/api/docs-json")
		}
	default:
		if specOptional {
			return engine.Surface{Warnings: []string{"no specification was configured, so the surface is " +
				"what framework adapters, a browser recording and crawling could observe"}}, nil
		}
		return engine.Surface{}, fmt.Errorf("no specification configured and probing is disabled")
	}

	res, err := openapi.Parse(raw, cfg.Target.BaseURL, source)
	if err != nil {
		return engine.Surface{}, err
	}
	return engine.Surface{
		SpecDerived:  true,
		SpecSource:   source,
		SpecTitle:    res.Title,
		SpecVersion:  res.Version,
		Fidelity:     res.Fidelity,
		Operations:   res.Operations,
		ExternalRefs: res.ExternalRefs,
		Warnings:     res.Warnings,
	}, nil
}

// fetchSpec returns the document's body and the Content-Type it was served with.
//
// It reads through Relay, not Do: a specification is read whole, as served, and
// is never evidence. Do's evidence limit would cut a large document, and a cut
// document parses as a malformed one. Relay's limit equals
// openapi.MaxDocumentBytes, the limit for a specification read from a file.
func fetchSpec(ctx context.Context, client *httpx.Client, rawURL string) ([]byte, string, error) {
	resp, err := client.Relay(ctx, httpx.Request{
		Method: "GET",
		URL:    rawURL,
		Header: map[string][]string{"Accept": {"application/json, application/yaml, */*"}},
	})
	if err != nil {
		var tooLarge *httpx.ErrRelayTooLarge
		if errors.As(err, &tooLarge) {
			return nil, "", &specTooLargeError{limit: tooLarge.Limit}
		}
		return nil, "", fmt.Errorf("cannot fetch specification: %w", err)
	}
	if resp.Status < 200 || resp.Status > 299 {
		return nil, "", &specStatusError{status: resp.Status}
	}
	return resp.Body, resp.Header.Get("Content-Type"), nil
}

// specTooLargeError is a specification the target served whole, over the size
// a specification may have: it responded, and its document cannot be used.
type specTooLargeError struct{ limit int64 }

func (e *specTooLargeError) Error() string {
	return fmt.Sprintf("the specification exceeds the %d MiB limit", e.limit>>20)
}

// specStatusError is a specification request the target answered with a
// non-success status: it responded, and has no document there.
type specStatusError struct{ status int }

func (e *specStatusError) Error() string {
	return fmt.Sprintf("specification request returned status %d", e.status)
}

func scopeStrings(p *scope.Policy) []string { return p.EntryStrings() }

// newRunID is time-ordered so runs sort naturally, with a random suffix so two
// runs started in the same second cannot collide.
func newRunID(t time.Time) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return t.UTC().Format("20060102T150405Z")
	}
	return t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}

// recordOutcomes reports each record, adding every one that may still exist to
// the run's incomplete cleanup.
func recordOutcomes(created []record.Created, incomplete []string) ([]engine.RecordOutcome, []string) {
	out := make([]engine.RecordOutcome, 0, len(created))
	for _, c := range created {
		problem := c.Problem
		if c.Exists && !c.Removed {
			problem = c.RemovalProblem
			where := c.URL
			if where == "" {
				where = "an address the application did not return"
			}
			incomplete = append(incomplete, fmt.Sprintf("record %s created as %s at %s was not shown to be "+
				"removed: %s", c.Recipe.Type, c.Owner, where, c.RemovalProblem))
		}
		out = append(out, engine.RecordOutcome{
			Type: c.Recipe.Type, Owner: c.Owner, ID: c.ID, URL: c.URL,
			Created: c.Exists, Removed: c.Removed, Problem: problem,
		})
	}
	sort.Strings(incomplete)
	return out, incomplete
}

// origin returns a URL's scheme and host, the base record paths resolve on.
func origin(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	return u.Scheme + "://" + u.Host
}

// CleanupRequestsPerWrite is the most a single cross-owner write needs after it
// is sent: the owner's after-read, the restoring write and its verification,
// with one to spare.
const CleanupRequestsPerWrite = 4

// cleanupAllowance sizes the requests reserved above the budget for restoring
// fixtures: enough for every write the configuration could make, and no more.
func cleanupAllowance(cfg config.Config) int {
	attackers := len(cfg.Identities) - 1
	if attackers < 1 {
		attackers = 1
	}
	var writes int
	for _, r := range cfg.Resources {
		if r.Mutation != nil {
			writes += attackers
		}
	}
	return writes*CleanupRequestsPerWrite + recordCleanup(cfg)
}

// recordCleanup is what removing every declared record can cost.
func recordCleanup(cfg config.Config) int {
	var n int
	for _, r := range cfg.Records {
		creators := len(cfg.Identities)
		if len(r.As) > 0 {
			creators = len(r.As)
		}
		n += creators * record.RequestsPerRecord
	}
	return n
}

// stoppedEarly says why an assessment ended before finishing its plan, or ""
// when it did not.
func stoppedEarly(ctx context.Context, cfg config.Config, usage httpx.BudgetUsage, halted string,
	res engine.Result) string {
	if halted != "" {
		return halted
	}
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Sprintf("the %d-minute duration limit (assessment.maxDurationMinutes) was reached",
			cfg.Assessment.MaxDurationMinutes)
	case errors.Is(ctx.Err(), context.Canceled):
		return "the assessment was interrupted"
	}
	if usage.Limit > 0 && usage.Used >= usage.Limit {
		for _, e := range res.Coverage {
			if e.Cause == model.CauseBudgetExceeded {
				return fmt.Sprintf("the %d-request budget (assessment.maxRequests) was spent", usage.Limit)
			}
		}
	}
	return ""
}

// confirmationInput supplies the operator's answer to the aggressive-profile
// prompt, and whether there is a terminal to ask on. It is a variable so that
// tests can answer the prompt.
var confirmationInput = func() (io.Reader, bool) {
	info, err := os.Stdin.Stat()
	return os.Stdin, err == nil && info.Mode()&os.ModeCharDevice != 0
}

// confirmAggressive is the last gate before aggressive testing starts.
//
// The configuration has already declared the target disposable; this asks the
// person running the command to say which target they mean, by typing its exact
// origin. Typing the name, rather than answering y, is the established pattern
// for irreversible operations: it cannot be answered by reflex, and it catches a
// configuration copied from the wrong environment. --yes replaces the prompt for
// a run with no terminal and changes nothing else.
func confirmAggressive(cfg config.Config, yes bool, stderr io.Writer) error {
	origin, err := scope.ParseOrigin(cfg.Target.BaseURL)
	if err != nil {
		return fail(ExitUsage, "the target's origin could not be established, so aggressive "+
			"testing cannot be confirmed: %v", err)
	}
	want := origin.String()
	if yes {
		fmt.Fprintf(stderr, "sulayi: aggressive profile confirmed by --yes for %s\n", want)
		return nil
	}
	in, terminal := confirmationInput()
	if !terminal {
		return fail(ExitUsage, "the aggressive profile needs confirmation and there is no terminal "+
			"to ask on. Run it interactively, or pass --yes to confirm %s", want)
	}
	fmt.Fprintf(stderr, "The aggressive profile may change or destroy any data %s holds.\n"+
		"Type the target origin to confirm: ", want)
	line, _ := bufio.NewReader(in).ReadString('\n')
	if strings.TrimSpace(line) != want {
		return fail(ExitUsage, "confirmation did not match %s; nothing was sent", want)
	}
	return nil
}

// missingIn counts the referenced names the credentials file does not define.
// It reports counts only; which names a file holds is not printed.
func missingIn(creds *identity.EnvFile, names []string) int {
	var n int
	for _, name := range names {
		if !creds.Has(name) {
			n++
		}
	}
	return n
}

// readBounded reads at most limit bytes of a file, refusing a larger one.
func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("the file exceeds %d bytes", limit)
	}
	return data, nil
}

func crawlHeaders() map[string][]string {
	return map[string][]string{"Accept": {"text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"}}
}

// crawlMustStop reports whether a failed crawl request means the crawl must
// end: the budget is spent, the run is cancelled or out of time.
func crawlMustStop(ctx context.Context, err error) bool {
	var spent *httpx.ErrBudgetExceeded
	return errors.As(err, &spent) || ctx.Err() != nil
}

// inferFromNavigation gives an inferred expectation to each GET route that
// signed-in crawling reached and anonymous crawling did not, when nothing else
// stated one.
func inferFromNavigation(ops []model.Operation) ([]model.Operation, int) {
	out := make([]model.Operation, len(ops))
	copy(out, ops)
	var n int
	for i := range out {
		op := &out[i]
		if op.Method != http.MethodGet || op.Security != nil {
			continue
		}
		var signedIn, anonymous bool
		for _, src := range op.Sources {
			if src.Kind != model.SourceCrawl {
				continue
			}
			if strings.HasPrefix(src.Ref, "crawl "+model.AnonymousIdentity().ID+" ") {
				anonymous = true
			} else {
				signedIn = true
			}
		}
		if signedIn && !anonymous {
			op.Security = []model.SecurityRequirement{{Schemes: []string{model.SchemeAuthenticatedNavigation}}}
			n++
		}
	}
	return out, n
}

// nativeChecks are the operation checks every assessment registers. A check
// added here must be in the weakness-class catalogue; a test reads this list.
func nativeChecks(client *httpx.Client, signals outcome.Signals, fixtures []resource.Fixture,
	control *identity.Control, now func() time.Time) []engine.Check {
	inj := check.Injection{Client: client, Control: control, Resources: fixtures, Now: now}
	return []engine.Check{
		check.AuthRequired{
			Client:         client,
			Signals:        signals,
			BaselineProbes: 2,
			Resources:      fixtures,
			Control:        control,
			Now:            now,
		},
		check.SQLInjection{Injection: inj},
		check.ReflectedXSS{Injection: inj},
		check.TemplateInjection{Injection: inj},
		check.OpenRedirect{Injection: inj},
		check.StackTrace{Injection: inj},
		check.CORSCredentialed{Injection: inj},
	}
}

// resourceChecks are the cross-owner and cross-role checks.
func resourceChecks(signals outcome.Signals, now func() time.Time) (owner, role engine.ResourceCheck) {
	return check.CrossOwner{Signals: signals, Now: now}, check.CrossRole{Signals: signals, Now: now}
}
