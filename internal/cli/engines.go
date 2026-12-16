package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/jaylordibe/sulayi/internal/config"
	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/gateway"
	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
	"github.com/jaylordibe/sulayi/internal/scanner/gitleaks"
	"github.com/jaylordibe/sulayi/internal/scanner/nuclei"
	"github.com/jaylordibe/sulayi/internal/scanner/sast"
	"github.com/jaylordibe/sulayi/internal/scanner/schemathesis"
	"github.com/jaylordibe/sulayi/internal/scanner/trivy"
	"github.com/jaylordibe/sulayi/internal/scanner/zap"
)

// registeredEngines maps the configuration onto the engine integrations, in
// the order they run.
func registeredEngines(cfg config.Config) []scanner.Registered {
	e := cfg.Engines
	return []scanner.Registered{
		{Engine: trivy.New(), Settings: e.Trivy.EngineSettings()},
		{Engine: gitleaks.New(), Settings: e.Gitleaks.EngineSettings()},
		{Engine: sast.For(e.SAST.Engine), Settings: e.SAST.EngineSettings()},
		{Engine: nuclei.New(), Settings: e.Nuclei.EngineSettings()},
		{Engine: zap.New(), Settings: e.ZAP.EngineSettings()},
		{Engine: schemathesis.New(), Settings: e.Schemathesis.EngineSettings()},
	}
}

// allIntegrations lists every engine integration, whatever the configuration
// selects, for `doctor` and `sulayi engines`.
func allIntegrations() []scanner.Engine {
	return []scanner.Engine{trivy.New(), gitleaks.New(), sast.Opengrep(), sast.Semgrep(), nuclei.New(), zap.New(),
		schemathesis.New()}
}

// engineEnvironment is what an assessment needs to run engines: the registry,
// where engines are installed, and a container runtime detected on first use,
// so an assessment in which no engine applies never contacts Docker or
// Podman. Close releases the runtime's private configuration directory.
type engineEnvironment struct {
	preferred string
	registry  engines.Registry
	home      engines.Home

	once    sync.Once
	runtime *container.Runtime
	err     error

	gwOnce sync.Once
	gw     *gateway.Gateway
	gwErr  error
}

// Close stops the run's gateway, if one was started, and releases the
// runtime's private configuration directory.
func (e *engineEnvironment) Close() {
	if e.gw != nil {
		e.gw.Close()
	}
	e.runtime.Close()
}

func newEngineEnvironment(cfg config.Config) (*engineEnvironment, error) {
	reg, err := engines.Load()
	if err != nil {
		return nil, err
	}
	home, err := engines.DefaultHome()
	if err != nil {
		return nil, err
	}
	return &engineEnvironment{preferred: cfg.Engines.Runtime, registry: reg, home: home}, nil
}

// detect finds the runtime once.
func (e *engineEnvironment) detect(ctx context.Context) (*container.Runtime, error) {
	e.once.Do(func() { e.runtime, e.err = container.Detect(ctx, e.preferred) })
	return e.runtime, e.err
}

// engineTraffic is how what engines ask for reaches Sulayi's client: as the
// anonymous identity, attributed in the request log to the engine running, and
// within a share of the run's request budget, so the native checks that run
// after the engines always have theirs. Each engine gets an equal part of what
// is left of the share, so the first engine cannot spend what the ones after
// it are owed.
type engineTraffic struct {
	client *httpx.Client
	// limit is the engines' share of the budget; zero means unlimited, as
	// the budget itself is.
	limit int64

	sent atomic.Int64
	// until is the running engine's allotment, as a total of sent: it stops
	// when sent passes it.
	until     atomic.Int64
	engine    atomic.Value // string
	exhausted atomic.Bool
}

// engineShare is the part of the request budget external engines may use.
const engineShare = 2 // one half

func newEngineTraffic(client *httpx.Client, maxRequests int) *engineTraffic {
	t := &engineTraffic{client: client}
	if maxRequests > 0 {
		t.limit = int64(maxRequests / engineShare)
	}
	t.engine.Store("")
	return t
}

// begin attributes what follows to an engine, and allots it an equal part of
// what is left of the engines' share, divided among itself and the after
// target-facing engines that may still run once it is done.
func (t *engineTraffic) begin(engine string, after int) {
	t.engine.Store(engine)
	t.exhausted.Store(false)
	if t.limit > 0 {
		used := t.sent.Load()
		t.until.Store(used + (t.limit-used)/int64(after+1))
	}
}

func (t *engineTraffic) send(ctx context.Context, method, u string, header map[string][]string,
	body []byte) (model.Exchange, error) {
	if t.limit > 0 && t.sent.Add(1) > t.until.Load() {
		t.sent.Add(-1)
		t.exhausted.Store(true)
		err := &httpx.ErrNotSent{Err: fmt.Errorf("external engines may use %d of this run's requests, "+
			"shared among the engines that run, and this engine has used its part", t.limit)}
		return model.Exchange{Request: model.CapturedRequest{Method: method}, Err: err.Error()}, err
	}
	ex, err := t.client.Do(ctx, httpx.Request{Method: method, URL: u, Header: header, Body: body,
		Source: "engine:" + t.engine.Load().(string)})
	var (
		spent   *httpx.ErrBudgetExceeded
		refused *httpx.ErrRefused
		scope   *httpx.ErrOutOfScope
	)
	switch {
	case errors.As(err, &spent):
		t.exhausted.Store(true)
	case errors.As(err, &refused), errors.As(err, &scope):
		// Refused before it was sent: it cost the budget nothing, so it
		// costs the engines' share nothing either.
		t.sent.Add(-1)
	}
	return ex, err
}

// options builds the scanner options for one assessment. A target-facing
// engine reaches the target only through traffic, which is Sulayi's client.
func (e *engineEnvironment) options(runID string, traffic *engineTraffic) scanner.Options {
	var noGateway string
	if gateway.Image == "" {
		noGateway = "this build of Sulayi has no gateway image; a development build gets one with " +
			"`make gateway-image build`"
	}
	return scanner.Options{
		Registry:  e.registry,
		RunID:     runID,
		NoGateway: noGateway,
		Gateway: func(ctx context.Context, engine string, after int) (scanner.Gateway, error) {
			e.gwOnce.Do(func() {
				rt, err := e.detect(ctx)
				if err != nil {
					e.gwErr = err
					return
				}
				e.gw, e.gwErr = gateway.Start(ctx, rt, gateway.Config{
					Image: gateway.Image, Name: scanner.ContainerName(runID, "gateway"), Send: traffic.send,
				})
			})
			if e.gwErr != nil {
				return scanner.Gateway{}, e.gwErr
			}
			traffic.begin(engine, after)
			return scanner.Gateway{Name: e.gw.Name(), CACert: e.gw.CACert(), Exhausted: traffic.exhausted.Load}, nil
		},
		Runtime: func(ctx context.Context) (scanner.Containers, error) {
			rt, err := e.detect(ctx)
			if err != nil {
				return nil, err
			}
			return rt, nil
		},
		Resolve: func(ctx context.Context, id string) (engines.Resolved, error) {
			rt, err := e.detect(ctx)
			if err != nil {
				return engines.Resolved{}, err
			}
			return engines.Resolve(ctx, rt, e.registry, e.home, id)
		},
	}
}

func newEnginesCommand(stdout, stderr io.Writer) *cobra.Command {
	var runtimeName string
	cmd := &cobra.Command{
		Use:   "engines",
		Short: "List, install, update and select the external engines Sulayi can run",
		Long: "External engines run as containers pinned by digest, with no network of their own\n" +
			"(ADR-0030). Only the versions in Sulayi's built-in registry can be installed, and\n" +
			"nothing is installed or updated during an assessment.\n\n" +
			"Installing needs Docker or Podman, and downloads from the engines' upstream\n" +
			"registries and release pages. Registry logins stored for Docker or Podman are not used.",
	}
	cmd.PersistentFlags().StringVar(&runtimeName, "runtime", "", "container runtime: docker or podman (default: whichever is found)")

	withRuntime := func(ctx context.Context, fn func(*container.Runtime, engines.Registry, engines.Home) error) error {
		reg, err := engines.Load()
		if err != nil {
			return fail(ExitInternal, "%v", err)
		}
		home, err := engines.DefaultHome()
		if err != nil {
			return fail(ExitInternal, "%v", err)
		}
		rt, err := container.Detect(ctx, runtimeName)
		if err != nil {
			return fail(ExitUsage, "no usable container runtime: %v", err)
		}
		defer rt.Close()
		return fn(rt, reg, home)
	}
	say := func(format string, args ...any) { fmt.Fprintf(stdout, format+"\n", args...) }

	list := &cobra.Command{
		Use:   "list",
		Short: "List the engines in the registry and their approved versions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			reg, err := engines.Load()
			if err != nil {
				return fail(ExitInternal, "%v", err)
			}
			writeRegistry(stdout, reg)
			return nil
		},
	}

	status := &cobra.Command{
		Use:   "status",
		Short: "Show which engines are installed and verified on this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withRuntime(cmd.Context(), func(rt *container.Runtime, reg engines.Registry, home engines.Home) error {
				fmt.Fprintf(stdout, "runtime   %s (%s)\nengines   %s\n\n", rt.Describe(), rt.Platform, home.Dir)
				writeStatus(cmd.Context(), stdout, rt, reg, home)
				return nil
			})
		},
	}

	install := &cobra.Command{
		Use:   "install <engine>[@version]...",
		Short: "Install approved engine versions: pull by digest, download and verify artefacts",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return withRuntime(cmd.Context(), func(rt *container.Runtime, reg engines.Registry, home engines.Home) error {
				ids, err := expandAll(reg, args)
				if err != nil {
					return fail(ExitUsage, "%v", err)
				}
				f := engines.NewFetcher()
				for _, arg := range ids {
					id, version, _ := strings.Cut(arg, "@")
					if err := engines.Install(cmd.Context(), rt, reg, home, f, id, version, say); err != nil {
						return fail(ExitAborted, "%s: %v", id, err)
					}
				}
				if err := ensureGateway(cmd.Context(), rt, reg, ids, say); err != nil {
					return fail(ExitAborted, "gateway: %v", err)
				}
				return nil
			})
		},
	}

	var check bool
	update := &cobra.Command{
		Use:   "update [engine]...",
		Short: "Move installed engines to the registry's newest approved version and refresh databases",
		RunE: func(cmd *cobra.Command, args []string) error {
			return withRuntime(cmd.Context(), func(rt *container.Runtime, reg engines.Registry, home engines.Home) error {
				if check {
					writeStatus(cmd.Context(), stdout, rt, reg, home)
					return nil
				}
				// "all" means every installed engine; Update picks them.
				var ids []string
				if !(len(args) == 1 && args[0] == "all") {
					ids = args
				}
				if err := engines.Update(cmd.Context(), rt, reg, home, engines.NewFetcher(), ids, say); err != nil {
					return fail(ExitAborted, "%v", err)
				}
				if len(ids) == 0 {
					st, err := home.LoadState()
					if err != nil {
						return fail(ExitAborted, "%v", err)
					}
					for id := range st.Selected {
						ids = append(ids, id)
					}
				}
				// A newer Sulayi pins a newer gateway: updating fetches it.
				if err := ensureGateway(cmd.Context(), rt, reg, ids, say); err != nil {
					return fail(ExitAborted, "gateway: %v", err)
				}
				return nil
			})
		},
	}
	update.Flags().BoolVar(&check, "check", false, "report what is installed and what is newer, and change nothing")

	use := &cobra.Command{
		Use:   "use <engine>@<version>",
		Short: "Select another approved, installed version of an engine (rollback)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, version, ok := strings.Cut(args[0], "@")
			if !ok {
				return fail(ExitUsage, "give a version: sulayi engines use %s@<version>", id)
			}
			return withRuntime(cmd.Context(), func(rt *container.Runtime, reg engines.Registry, home engines.Home) error {
				if err := engines.Use(cmd.Context(), rt, reg, home, id, version); err != nil {
					return fail(ExitUsage, "%v", err)
				}
				say("%s %s selected", id, version)
				return nil
			})
		},
	}

	cmd.AddCommand(list, status, install, update, use)
	return cmd
}

// expandAll turns "all" into every engine id.
// imageStore is what ensureGateway needs of a container runtime.
type imageStore interface {
	ImagePresent(ctx context.Context, ref string) (bool, error)
	Pull(ctx context.Context, ref string) error
}

// ensureGateway pulls the gateway image this build pins, by digest, when one of
// the engines just installed or updated reaches the target through it.
// Installing an engine is the operator's request for what it needs to run;
// without the gateway, Nuclei, ZAP and Schemathesis are installed and unusable.
func ensureGateway(ctx context.Context, rt imageStore, reg engines.Registry, ids []string, say func(string, ...any)) error {
	needed := false
	for _, arg := range ids {
		id, _, _ := strings.Cut(arg, "@")
		if e, ok := reg.Engine(id); ok && e.Network == engines.NetworkGateway {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}
	if gateway.Image == "" {
		say("gateway: none in this build; nuclei, zap and schemathesis cannot run until it is built with `make gateway-image`")
		return nil
	}
	present, err := rt.ImagePresent(ctx, gateway.Image)
	if err != nil {
		return err
	}
	if present {
		say("gateway: image already present (%s)", gateway.Image)
		return nil
	}
	if !strings.Contains(gateway.Image, "@sha256:") {
		// A development build's local image id names nothing a registry has.
		return fmt.Errorf("the image %s this build was linked with is not present; build it with `make gateway-image`", gateway.Image)
	}
	say("gateway: pulling %s", gateway.Image)
	return rt.Pull(ctx, gateway.Image)
}

func expandAll(reg engines.Registry, args []string) ([]string, error) {
	if len(args) == 1 && args[0] == "all" {
		var ids []string
		for _, e := range reg.Engines {
			ids = append(ids, e.ID)
		}
		return ids, nil
	}
	for _, a := range args {
		id, _, _ := strings.Cut(a, "@")
		if _, ok := reg.Engine(id); !ok {
			return nil, fmt.Errorf("%s is not in the engine registry; sulayi engines list shows what is", id)
		}
	}
	return args, nil
}

// unlocks returns what each engine adds, from its integration.
func unlocks() map[string]string {
	out := map[string]string{}
	for _, e := range allIntegrations() {
		out[e.Meta().ID] = e.Meta().Unlocks
	}
	return out
}

func writeRegistry(w io.Writer, reg engines.Registry) {
	u := unlocks()
	for _, e := range reg.Engines {
		v := e.Versions[0]
		reach := "no network"
		if e.Network == engines.NetworkGateway {
			reach = "reaches the target only through Sulayi's gateway"
		}
		fmt.Fprintf(w, "%-13s %-10s %s, %s\n", e.ID, v.Version, e.License, reach)
		what := u[e.ID]
		if what == "" {
			what = "not integrated in this build: it can be installed, and is never run"
		}
		fmt.Fprintf(w, "%-13s %s\n", "", what)
		fmt.Fprintf(w, "%-13s needs %s; %s\n", "", strings.Join(e.Inputs, " and "), e.Upstream)
		fmt.Fprintf(w, "%-13s %s\n", "", e.Ref(v))
		if len(e.Versions) > 1 {
			var older []string
			for _, o := range e.Versions[1:] {
				older = append(older, o.Version)
			}
			fmt.Fprintf(w, "%-13s also approved: %s\n", "", strings.Join(older, ", "))
		}
	}
	for _, c := range reg.Corpora {
		if v, ok := c.Version(""); ok {
			fmt.Fprintf(w, "%-13s %-10s %s (corpus)\n", c.ID, v.Version, c.License)
		} else {
			fmt.Fprintf(w, "%-13s %-10s fetched by sulayi engines install|update (database)\n", c.ID, "-")
		}
	}
}

// writeStatus reports each engine's installation, verifying what it can.
func writeStatus(ctx context.Context, w io.Writer, rt *container.Runtime, reg engines.Registry, home engines.Home) {
	st, _ := home.LoadState()
	ids := make([]string, 0, len(reg.Engines))
	for _, e := range reg.Engines {
		ids = append(ids, e.ID)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e, _ := reg.Engine(id)
		latest := e.Versions[0].Version
		r, err := engines.Resolve(ctx, rt, reg, home, id)
		switch {
		case err == nil:
			note := ""
			if r.Version.Version != latest {
				note = fmt.Sprintf(" (newer approved: %s; sulayi engines update %s)", latest, id)
			}
			fmt.Fprintf(w, "%-13s %-10s installed and verified%s\n", id, r.Version.Version, note)
			if r.Database.Digest != "" {
				age := "within the last hour"
				if d := time.Since(r.Database.Fetched); d >= time.Hour {
					age = fmt.Sprintf("%d hours ago", int(d.Hours()))
				}
				fmt.Fprintf(w, "%-13s %-10s database %s, fetched %s (sulayi engines update %s refreshes it)\n",
					"", "", r.Database.Digest[:19], age, id)
			}
		case errors.Is(err, engines.ErrNotInstalled):
			sel := st.Selected[id]
			if sel == "" {
				sel = latest
			}
			fmt.Fprintf(w, "%-13s %-10s not installed (sulayi engines install %s)\n", id, sel, id)
		default:
			fmt.Fprintf(w, "%-13s %-10s problem: %v\n", id, "", err)
		}
	}
}
