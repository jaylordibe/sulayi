package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
	"github.com/jaylordibe/sulayi/internal/redact"
)

// The single most important property in this file: **a failed engine is never
// a clean result.**
//
// Every path that does not end in usable output ends in a blocked Outcome with
// a cause and a sentence saying what was lost. There is no branch that returns
// an empty observation list and a completed status. That asymmetry is
// deliberate, because the alternative — a crashed scanner silently contributing
// nothing to a report that then reads as green — is the exact failure this
// project exists to prevent, committed with somebody else's tool.

// Options configures a run.
type Options struct {
	// Runtime returns the container runtime, or why there is none. It is
	// called only for an engine that passed every other check, so a run with
	// nothing to start never contacts Docker or Podman. Nil means none.
	Runtime func(context.Context) (Containers, error)
	// Resolve finds the installed, verified version of an engine. It pulls
	// and downloads nothing.
	Resolve func(ctx context.Context, id string) (engines.Resolved, error)
	// Registry describes every engine Sulayi knows.
	Registry engines.Registry
	// Gateway returns the run's gateway, starting it on first use, or why
	// there is none. It is called only for a target-facing engine that passed
	// every other check and is installed, with the engine's id, so that what
	// the engine sends is attributed to it in the request log, and with the
	// number of target-facing engines that may still run after it, so that
	// one engine cannot spend what the engines after it are owed. Nil means
	// there is none.
	Gateway func(ctx context.Context, engine string, after int) (Gateway, error)
	// NoGateway, when set, says why no gateway can exist in this run at all,
	// such as a build without a gateway image. It is checked before anything
	// is started.
	NoGateway string
	// Redactor sanitizes imported evidence before it is persisted.
	Redactor *redact.Redactor
	// RunID identifies the assessment.
	RunID string
	// Now supplies the clock, injected so runs are reproducible.
	Now func() time.Time

	// gatewayEnginesAfter is set by RunAll for each engine: how many
	// target-facing engines may still run after it.
	gatewayEnginesAfter int
}

// Gateway is a running gateway a target-facing engine joins.
type Gateway struct {
	// Name is the gateway container's name.
	Name string
	// CACert is the PEM certificate of the run's authority, which signs the
	// certificates the gateway presents for HTTPS targets.
	CACert []byte
	// Exhausted reports that a request an engine asked for was not sent
	// because the engines' share of the request budget, or the whole budget,
	// was spent. Nil means it never is.
	Exhausted func() bool
}

// CACertFile is the name, in an engine's working directory, of the run's
// certificate authority for a target-facing engine to trust.
const CACertFile = "sulayi-gateway-ca.pem"

// Containers runs one container to completion. *container.Runtime satisfies
// it; tests substitute a fake.
type Containers interface {
	Run(ctx context.Context, s container.RunSpec) (proc.Result, error)
}

// Run executes one engine end to end.
func Run(ctx context.Context, e Engine, t Target, s Settings, opts Options) Outcome {
	meta := e.Meta()
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	out := Outcome{Engine: meta.ID}
	finish := func(o Outcome) Outcome {
		o.Duration = now().Sub(started)
		return o
	}

	blocked := func(cause model.BlockedCause, format string, args ...any) Outcome {
		out.Status = StatusBlocked
		out.Cause = cause
		// The detail always says what was lost, not just what broke. "Nuclei
		// failed" invites a reader to move on; naming the consequence does not.
		out.Detail = strings.TrimRight(fmt.Sprintf(format, args...), ". ") +
			". No result from this engine was imported, " +
			"and the weakness classes it would have covered remain unassessed"
		return finish(out)
	}
	// notSelected is an engine the plan did not choose. An engine the operator
	// required is blocked instead, so its absence is in the ledger.
	notSelected := func(status Status, cause model.BlockedCause, format string, args ...any) Outcome {
		if s.Required() {
			return blocked(cause, format, args...)
		}
		out.Status = status
		out.Cause = cause
		out.Detail = fmt.Sprintf(format, args...)
		return finish(out)
	}

	if s.Disabled() {
		out.Status = StatusSkipped
		out.Detail = meta.Title + " is disabled by configuration"
		return finish(out)
	}
	entry, ok := opts.Registry.Engine(meta.ID)
	if !ok {
		return blocked(model.CauseEngineUnavailable, "%s is not in the engine registry", meta.Title)
	}

	// Inputs, then the engine's own prerequisites: an engine with nothing to
	// read is not applicable, which is not a failure.
	if need := missingInput(entry, t); need != "" {
		return notSelected(StatusSkipped, model.CauseEnvironmentMismatch, "%s needs %s", meta.Title, need)
	}
	if why := e.Prerequisite(t, s); why != "" {
		return notSelected(StatusSkipped, model.CauseEnvironmentMismatch, "%s", why)
	}

	// Safety profile. An engine that sends attack traffic must not run because
	// it happens to be installed under a reconnaissance profile.
	required := e.RequiredProfile(s)
	if allowed, cause := model.GateProfile(t.Profile, required); !allowed {
		return notSelected(StatusSkipped, cause, "%s as configured requires the %s profile and the "+
			"effective profile is %s, so it was not run", meta.Title, required, t.Profile)
	}

	// Isolation. A target-facing engine runs only inside a gateway's
	// network namespace; without one it is not started at all.
	noGateway := func(why any) Outcome {
		return notSelected(StatusUnavailable, model.CauseSafetyPolicy,
			"%s was not run: it reaches the target, and it may do so only through Sulayi's "+
				"gateway, which is not available (%v)", meta.Title, why)
	}
	if entry.Network == engines.NetworkGateway {
		switch {
		case opts.NoGateway != "":
			return noGateway(opts.NoGateway)
		case opts.Gateway == nil:
			return noGateway("no gateway was configured")
		}
	}
	var runtime Containers
	if opts.Runtime != nil {
		var rtErr error
		if runtime, rtErr = opts.Runtime(ctx); rtErr != nil {
			return notSelected(StatusUnavailable, model.CauseEngineUnavailable,
				"%s was not run: no usable container runtime (%v)", meta.Title, rtErr)
		}
	}
	if runtime == nil {
		return notSelected(StatusUnavailable, model.CauseEngineUnavailable,
			"%s was not run: no container runtime was configured", meta.Title)
	}

	if opts.Resolve == nil {
		return blocked(model.CauseEngineUnavailable, "%s could not be resolved", meta.Title)
	}
	resolved, err := opts.Resolve(ctx, meta.ID)
	if err != nil {
		if errors.Is(err, engines.ErrNotInstalled) {
			return notSelected(StatusUnavailable, model.CauseEngineUnavailable, "%s was not run: %v", meta.Title, err)
		}
		return blocked(model.CauseEngineUnavailable, "%s could not be verified: %v", meta.Title, err)
	}

	// The gateway is started only for an engine that will run: starting it
	// runs a container and the isolation probe.
	var gw Gateway
	if entry.Network == engines.NetworkGateway {
		var gwErr error
		gw, gwErr = opts.Gateway(ctx, meta.ID, opts.gatewayEnginesAfter)
		if gwErr == nil && gw.Name == "" {
			gwErr = errors.New("the gateway has no name")
		}
		if gwErr != nil {
			return noGateway(gwErr)
		}
	}

	work, cleanup, err := newWorkspace(meta.ID)
	if err != nil {
		return blocked(model.CauseEngineUnavailable, "%s could not be given a working directory: %v",
			meta.Title, err)
	}
	// Cleanup is deferred immediately after creation, so no later return path
	// can leave a temporary directory behind.
	defer cleanup()

	if gw.Name != "" {
		work.CACert = filepath.Join(work.Dir, CACertFile)
		if err := os.WriteFile(work.CACert, gw.CACert, 0o644); err != nil {
			return blocked(model.CauseEngineUnavailable, "%s could not be given the gateway's certificate: %v",
				meta.Title, err)
		}
	}
	inv, err := e.Invocation(t, s, resolved, work)
	if err != nil {
		return blocked(model.CauseEngineUnavailable, "%s could not be invoked: %v", meta.Title, err)
	}
	spec := inv.Run
	// What the engine may not choose.
	spec.Name = ContainerName(opts.RunID, meta.ID)
	spec.Image = resolved.Ref
	spec.JoinNetworkOf = ""
	if entry.Network == engines.NetworkGateway {
		spec.JoinNetworkOf = gw.Name
	}
	spec.Memory = entry.Resources.Memory
	spec.CPUs = entry.Resources.CPUs
	spec.PIDs = entry.Resources.PIDs
	spec.Timeout = s.Timeout()
	spec.MaxStdout = MaxStdout
	spec.MaxStderr = MaxStderr
	if spec.User == "" && writable(spec.Mounts) {
		if u, ok := runtime.(interface{ HostUser() string }); ok {
			spec.User = u.HostUser()
		}
	}

	prov := inv.Provenance
	prov.Engine = meta.ID
	prov.Version = resolved.Version.Version
	prov.Image = resolved.Ref
	prov.Pinned = true
	prov.Arguments = redactArgs(spec.Args, opts.Redactor)
	if prov.RuleSource == "" {
		prov.RuleSource = resolved.Provenance()
	}
	out.Provenance = prov

	runCtx, stopSpent, spent := stopWhenSpent(ctx, meta, gw)
	res, runErr := runtime.Run(runCtx, spec)
	stopSpent()
	if spent() && ctx.Err() == nil {
		// Stopped by us, because nothing more it asked for would be sent:
		// what it streamed until then is read, and it is partial because
		// the share was spent, which is recorded below.
		res.Cancelled, runErr = false, nil
	}
	out.Stderr = proc.Sanitize(res.Stderr, 0)
	if out.Stderr != "" && opts.Redactor != nil {
		out.Stderr = opts.Redactor.String(out.Stderr)
	}
	out.Stderr = lastBytes(out.Stderr, MaxStringBytes)

	switch {
	case res.TimedOut:
		return blocked(model.CauseBudgetExceeded,
			"%s exceeded its %s time budget and was stopped, and its container removed",
			meta.Title, s.Timeout())
	case res.Cancelled:
		return blocked(model.CauseCancelled, "%s was cancelled before it finished", meta.Title)
	case res.StdoutTruncated:
		// Refused rather than parsed. A truncated document holds fewer results
		// than the engine produced, and importing it would understate what was
		// found while looking like a complete scan.
		return blocked(model.CauseBudgetExceeded,
			"%s produced more than %d bytes of output; it was refused rather than truncated, "+
				"because a partial document reports fewer results than the engine found",
			meta.Title, MaxStdout)
	}

	// A non-zero exit is not automatically failure: several scanners use exit
	// status to signal "findings present". The engine's own normalizer decides,
	// and a document that will not parse is what actually settles it.
	norm, nerr := e.Normalize(res.Stdout, work, prov, s)
	if nerr != nil {
		detail := fmt.Sprintf("%s produced output that could not be read: %v", meta.Title, nerr)
		var parseExit *proc.ExitError
		if errors.As(runErr, &parseExit) {
			detail += fmt.Sprintf(" (it exited with status %d)", parseExit.Code)
		} else if runErr != nil {
			detail += fmt.Sprintf(" (%v)", runErr)
		}
		return blocked(model.CauseEngineUnavailable, "%s", detail)
	}

	// A non-zero exit with nothing to show for it is a crash, whatever the
	// document parsed to.
	//
	// The two cases have to be separated. Several scanners exit non-zero to mean
	// "findings were present", so a bare non-zero status cannot be a failure;
	// but an engine that exited badly *and* produced no results did not complete
	// a scan, and reporting that as a completed scan with nothing found is the
	// precise shape of a false clean report.
	var exitErr *proc.ExitError
	if errors.As(runErr, &exitErr) && len(norm.Observations) == 0 {
		return blocked(model.CauseEngineUnavailable,
			"%s exited with status %d and produced no results, so it did not complete a scan",
			meta.Title, exitErr.Code)
	}
	if exitErr != nil && meta.ExitStatusIsError {
		norm.Partial = true
		norm.Limitations = append(norm.Limitations, fmt.Sprintf(
			"%s exited with status %d, which this integration only sees when a scan fails partway; "+
				"what it reported was kept, and nothing it would have covered is counted as assessed",
			meta.Title, exitErr.Code))
	}
	if runErr != nil && exitErr == nil {
		// The client failed for a reason other than the engine's exit status:
		// the container could not be started or removed.
		return blocked(model.CauseEngineUnavailable, "%s could not be run: %v", meta.Title, runErr)
	}

	// An engine whose requests stopped being sent part way did not complete
	// its scan, whatever it reports: it saw refusals where the target would
	// have answered.
	if gw.Exhausted != nil && gw.Exhausted() {
		norm.Partial = true
		norm.Limitations = append(norm.Limitations, fmt.Sprintf(
			"%s's requests stopped being sent part way, because the share of the request budget "+
				"external engines may use was spent; it saw refusals where the target would have "+
				"answered, so nothing it would have covered is counted as assessed", meta.Title))
	}

	if len(norm.Observations) > MaxObservations {
		norm.Observations = norm.Observations[:MaxObservations]
		norm.Partial = true
		norm.Limitations = append(norm.Limitations, fmt.Sprintf(
			"%s reported more than %d results; the remainder was not imported",
			meta.Title, MaxObservations))
	}

	out.Observations = sanitizeObservations(norm.Observations, opts.Redactor)
	out.Limitations = append(out.Limitations, norm.Limitations...)
	sort.Strings(out.Limitations)

	if norm.Partial {
		out.Status = StatusPartial
		out.Cause = model.CauseBudgetExceeded
		out.Detail = fmt.Sprintf("%s produced incomplete results. What it did report was imported "+
			"and is marked partial; the classes it would have covered are NOT counted as assessed, "+
			"because an incomplete scan of a class is not an assessment of it", meta.Title)
		// A partial run claims no coverage. This is the rule that stops "the
		// process launched" from becoming "the class was assessed".
		return finish(out)
	}

	out.Status = StatusCompleted
	out.Covered = norm.Covered
	out.Detail = fmt.Sprintf("%s %s completed and reported %d result(s)",
		meta.Title, prov.Version, len(out.Observations))
	return finish(out)
}

// ContainerName names a run's container so it can be removed whatever happens,
// and so two concurrent assessments never collide.
func ContainerName(runID, engine string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(runID) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	id := b.String()
	if len(id) > 40 {
		id = id[len(id)-40:]
	}
	if id == "" {
		id = "run"
	}
	return "sulayi-" + id + "-" + engine
}

func writable(ms []container.Mount) bool {
	for _, m := range ms {
		if !m.ReadOnly {
			return true
		}
	}
	return false
}

// newWorkspace creates a private temporary directory for one run.
func newWorkspace(id string) (Workspace, func(), error) {
	dir, err := os.MkdirTemp("", "sulayi-engine-"+id+"-")
	if err != nil {
		return Workspace{}, func() {}, err
	}
	// Owner-only: an engine's working directory holds its output, which can
	// contain fragments of target responses.
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return Workspace{}, func() {}, err
	}
	// Resolve symbolic links (macOS's temporary directory is one), because the
	// container runtime refuses a mount source that is a link.
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return Workspace{Dir: dir}, func() { _ = os.RemoveAll(dir) }, nil
}

// sanitizeObservations bounds and redacts everything an engine reported.
//
// Engine output is attacker-influenced by construction: a scanner reports what
// a target sent back, and a target chooses that. So it is sanitized for control
// characters, bounded in length, and passed through the run's redactor — which
// already knows this assessment's credentials, and which is the reason a
// reflected bearer token in a matched response does not reach disk.
func sanitizeObservations(in []Observation, red *redact.Redactor) []Observation {
	out := make([]Observation, 0, len(in))
	for _, o := range in {
		clean := Observation{
			RuleID:           sanitize(o.RuleID),
			RuleName:         sanitize(o.RuleName),
			Location:         sanitize(o.Location),
			Parameter:        sanitize(o.Parameter),
			Variant:          sanitize(o.Variant),
			SourceSeverity:   sanitize(o.SourceSeverity),
			SourceConfidence: sanitize(o.SourceConfidence),
			Detail:           sanitize(o.Detail),
			Evidence:         sanitize(o.Evidence),
			References:       sanitizeAll(o.References, 32),
		}
		if red != nil {
			// A runtime engine reports a URL; a source engine a file and line,
			// which URL handling would escape into something else.
			if l := strings.ToLower(clean.Location); strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
				clean.Location = red.URL(clean.Location)
			} else {
				clean.Location = red.String(clean.Location)
			}
			clean.Detail = red.String(clean.Detail)
			clean.Evidence = red.String(clean.Evidence)
			clean.RuleName = red.String(clean.RuleName)
			clean.Variant = red.String(clean.Variant)
		}
		if clean.RuleID == "" {
			// A result with nothing to identify it cannot be triaged, reported
			// or deduplicated. Importing it would add noise, not information.
			continue
		}
		out = append(out, clean)
	}
	return out
}

// redactArgs prepares an argument vector for display.
//
// A recorded command line is genuinely useful and is also the easiest place to
// leak a credential: a target URL can carry one in its query string, and an
// operator can put one in a header argument. Everything is redacted before it
// is stored, and the result is a record of what ran rather than a
// copy-and-paste command.
func redactArgs(args []string, red *redact.Redactor) []string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		c := proc.Sanitize(a, MaxStringBytes)
		if red != nil {
			c = red.String(red.URL(c))
		}
		out = append(out, c)
	}
	return out
}

// lastBytes keeps the end of s, at most limit bytes. An engine says why it
// failed last, after its start-up output: a JVM's logging set-up alone can
// fill the head.
func lastBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	start := len(s) - limit
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return "…" + s[start:]
}

// missingInput names the first input an engine needs and the run lacks.
func missingInput(entry engines.Engine, t Target) string {
	for _, in := range entry.Inputs {
		switch {
		case in == "source" && t.SourceRoot == "":
			return "an application checkout (engines.sourceRoot) and none is configured"
		case in == "spec" && t.SpecPath == "":
			return "an OpenAPI document on disk and the run has none"
		case in == "target" && t.BaseURL == "":
			return "a target"
		}
	}
	return ""
}

// spentGrace is how long an engine that streams its results may go on after
// its part of the budget is spent, to write out what it already found.
var spentGrace = 15 * time.Second

// stopWhenSpent returns the context an engine runs in. For an engine that
// streams its results through the gateway, it is cancelled spentGrace after
// the engine's part of the budget is spent; spent reports whether that
// happened. stop releases the watcher.
func stopWhenSpent(ctx context.Context, meta Meta, gw Gateway) (
	runCtx context.Context, stop func(), spent func() bool) {
	if !meta.StreamsResults || gw.Exhausted == nil {
		return ctx, func() {}, func() bool { return false }
	}
	runCtx, cancel := context.WithCancel(ctx)
	var stopped atomic.Bool
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-runCtx.Done():
				return
			case <-tick.C:
			}
			if !gw.Exhausted() {
				continue
			}
			select {
			case <-done:
				return
			case <-runCtx.Done():
				return
			case <-time.After(spentGrace):
			}
			stopped.Store(true)
			cancel()
			return
		}
	}()
	var once sync.Once
	return runCtx, func() { once.Do(func() { close(done); cancel() }) }, stopped.Load
}
