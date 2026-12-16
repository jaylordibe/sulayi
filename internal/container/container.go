// Package container runs external engines as OCI containers through the Docker
// or Podman command-line client (ADR-0030).
//
// It exists for one property: an engine Sulayi starts has no network of its
// own. Every container is started with `--network none`, or joined to the
// loopback-only namespace of Sulayi's gateway, and nothing in this package can
// express anything else. Images are named by digest, so the runtime verifies
// that what runs is what the registry approved; nothing is pulled while an
// assessment runs.
//
// The client is supervised like any other child process (internal/proc): an
// explicit argument vector, never a shell, and an environment built from
// nothing. It is given an empty client configuration directory, so registry
// logins the operator has stored are never read or sent.
package container

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/proc"
)

// Kind is a supported container runtime.
type Kind string

const (
	// Docker is Docker Engine or Docker Desktop.
	Docker Kind = "docker"
	// Podman is Podman, rootful or rootless.
	Podman Kind = "podman"
)

// NetworkNone is the only network an engine container is started with, unless
// it joins a gateway's namespace.
const NetworkNone = "none"

// Timeouts for runtime housekeeping, which must never hang an assessment.
const (
	probeTimeout  = 20 * time.Second
	removeTimeout = 30 * time.Second
	// PullTimeout bounds one image pull. Engine images are large.
	PullTimeout = 30 * time.Minute
)

// Runtime is a container client Sulayi may use.
type Runtime struct {
	// Kind is docker or podman.
	Kind Kind
	// Path is the resolved client executable.
	Path string
	// Endpoint is the daemon address the client talks to, when one was
	// resolved. It is passed explicitly so the client never needs the
	// operator's configuration directory.
	Endpoint string
	// Version is what the client reported about the server.
	Version string
	// Platform is the server's os/arch, e.g. linux/arm64: what an image or a
	// mounted binary must be built for.
	Platform string

	configDir string
}

// passEnv are the variables a container client may receive. They select a
// daemon and its transport security; none of them is a registry credential.
var passEnv = []string{
	"PATH", "HOME", "TMPDIR", "SYSTEMROOT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
	"DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH",
	"CONTAINER_HOST", "CONTAINER_CONNECTION", "CONTAINER_SSHKEY",
	"XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
}

// Detect finds a usable container runtime.
//
// preferred is "docker", "podman" or empty for whichever is found first, Docker
// before Podman. The runtime must answer a version query; a client whose daemon
// is not running is not usable.
func Detect(ctx context.Context, preferred string) (*Runtime, error) {
	kinds := []Kind{Docker, Podman}
	switch preferred {
	case "":
	case string(Docker), string(Podman):
		kinds = []Kind{Kind(preferred)}
	default:
		return nil, fmt.Errorf("container runtime %q is not supported; use docker or podman", preferred)
	}
	var problems []string
	for _, k := range kinds {
		path, err := exec.LookPath(string(k))
		if err != nil {
			problems = append(problems, string(k)+" was not found on PATH")
			continue
		}
		r := &Runtime{Kind: k, Path: path}
		if err := r.prepare(ctx); err != nil {
			r.Close()
			problems = append(problems, fmt.Sprintf("%s is installed but not usable: %v", k, err))
			continue
		}
		return r, nil
	}
	return nil, errors.New(strings.Join(problems, "; "))
}

// prepare creates the empty configuration directory, resolves the endpoint and
// asks the server for its version.
func (r *Runtime) prepare(ctx context.Context) error {
	dir, err := os.MkdirTemp("", "sulayi-runtime-")
	if err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	r.configDir = dir
	// Podman reads registry logins from this file when it is set, and from
	// Docker's configuration otherwise; both are pointed at nothing.
	if err := os.WriteFile(filepath.Join(dir, "auth.json"), []byte("{}\n"), 0o600); err != nil {
		return err
	}

	if r.Kind == Docker && os.Getenv("DOCKER_HOST") == "" {
		// The active context lives in the operator's configuration, which this
		// package otherwise never lets the client read. Asking for the
		// endpoint alone prints an address, never a credential.
		res, err := proc.Run(ctx, proc.Spec{
			Name: "docker context inspect", Path: r.Path,
			Args:    []string{"context", "inspect", "--format", "{{.Endpoints.docker.Host}}"},
			Env:     proc.MinimalEnv([]string{"PATH", "HOME", "USERPROFILE", "DOCKER_CONFIG", "DOCKER_CONTEXT"}, nil),
			Timeout: probeTimeout, MaxStdout: 4 << 10, MaxStderr: 4 << 10,
		})
		if err == nil {
			ep := strings.TrimSpace(string(res.Stdout))
			if strings.HasPrefix(ep, "ssh://") {
				return errors.New("the active Docker context uses an SSH endpoint, which Sulayi " +
					"does not support; use a local daemon or set DOCKER_HOST")
			}
			r.Endpoint = ep
		}
	}

	format := "{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}"
	if r.Kind == Podman {
		format = "{{.Server.Version}} {{.Server.OsArch}}"
	}
	res, err := r.run(ctx, "version", probeTimeout, 64<<10, "version", "--format", format)
	if err != nil {
		return fmt.Errorf("the server did not answer (%v)%s", err, stderrSuffix(res.Stderr))
	}
	fields := strings.Fields(proc.Sanitize(string(res.Stdout), 128))
	if len(fields) != 2 {
		return errors.New("the server did not report its version and platform")
	}
	r.Version, r.Platform = fields[0], fields[1]
	return nil
}

// Close removes the private configuration directory.
func (r *Runtime) Close() {
	if r != nil && r.configDir != "" {
		_ = os.RemoveAll(r.configDir)
	}
}

// Describe names the runtime for diagnostics and provenance.
func (r *Runtime) Describe() string {
	return fmt.Sprintf("%s %s", r.Kind, r.Version)
}

// env is the client's environment: the daemon selection and nothing else.
func (r *Runtime) env() []string {
	env := proc.MinimalEnv(passEnv, nil)
	env = append(env,
		"DOCKER_CONFIG="+r.configDir,
		"REGISTRY_AUTH_FILE="+filepath.Join(r.configDir, "auth.json"),
	)
	if r.Endpoint != "" && os.Getenv("DOCKER_HOST") == "" {
		env = append(env, "DOCKER_HOST="+r.Endpoint)
	}
	return env
}

func (r *Runtime) run(ctx context.Context, name string, timeout time.Duration, maxOut int64,
	args ...string) (proc.Result, error) {
	return proc.Run(ctx, proc.Spec{
		Name: string(r.Kind) + " " + name, Path: r.Path, Args: args, Env: r.env(),
		Timeout: timeout, MaxStdout: maxOut, MaxStderr: 64 << 10,
	})
}

// digestRef matches an image reference pinned by digest, and imageID a local
// image's id, which is the digest of its configuration and so pins its content
// just as well; a development build runs the gateway it built by id. A
// reference without either can resolve to different content tomorrow and is
// never run.
var (
	digestRef = regexp.MustCompile(`^[a-z0-9]+([._/:-][a-z0-9]+)*(:[A-Za-z0-9._-]{1,128})?@sha256:[a-f0-9]{64}$`)
	imageID   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// ValidRef reports whether ref is pinned by digest or is an image id.
func ValidRef(ref string) bool { return digestRef.MatchString(ref) || imageID.MatchString(ref) }

// ImagePresent reports whether the image is available locally.
func (r *Runtime) ImagePresent(ctx context.Context, ref string) (bool, error) {
	if !ValidRef(ref) {
		return false, fmt.Errorf("image reference %q is not pinned by digest", ref)
	}
	res, err := r.run(ctx, "image inspect", probeTimeout, 4<<10, "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		// Only "no such image" means absent. Any other failure — the daemon
		// went away — is a runtime problem, not a missing install.
		var exit *proc.ExitError
		if l := strings.ToLower(string(res.Stderr)); errors.As(err, &exit) &&
			(strings.Contains(l, "no such image") || strings.Contains(l, "image not known") ||
				strings.Contains(l, "no such object")) {
			return false, nil
		}
		return false, fmt.Errorf("the runtime could not be asked about %s: %v", ref, err)
	}
	return strings.TrimSpace(string(res.Stdout)) != "", nil
}

// Pull fetches an image by digest. The runtime verifies that the content it
// receives matches the digest; a mismatch fails the pull.
func (r *Runtime) Pull(ctx context.Context, ref string) error {
	if !ValidRef(ref) {
		return fmt.Errorf("image reference %q is not pinned by digest", ref)
	}
	res, err := r.run(ctx, "pull", PullTimeout, 1<<20, "pull", "--quiet", ref)
	if err != nil {
		return fmt.Errorf("pulling %s failed: %v%s", ref, err, stderrSuffix(res.Stderr))
	}
	return nil
}

// Mount is a bind mount.
type Mount struct {
	// Source is an absolute host path.
	Source string
	// Target is an absolute path in the container.
	Target string
	// ReadOnly mounts the source read-only.
	ReadOnly bool
}

// RunSpec is one container run.
//
// There is no field that grants a network, a capability, a device, a privileged
// mode or a host namespace: those cannot be asked for.
type RunSpec struct {
	// Name identifies the container so it can be removed whatever happens.
	Name string
	// Image is a digest-pinned reference.
	Image string
	// Entrypoint overrides the image's entrypoint, when set.
	Entrypoint string
	// Args follow the image reference.
	Args []string
	// JoinNetworkOf names a running gateway container whose loopback-only
	// namespace this container shares. Empty means no network at all.
	JoinNetworkOf string
	// Mounts are bind mounts.
	Mounts []Mount
	// Tmpfs are writable in-memory directories.
	Tmpfs []string
	// Env is literal environment for the container. Values are never read
	// from the operator's environment.
	Env map[string]string
	// ReadOnlyRoot makes the image's filesystem read-only.
	ReadOnlyRoot bool
	// Memory is a limit such as "2g"; CPUs a limit such as "2"; PIDs a process
	// limit. Zero values apply the defaults below.
	Memory string
	CPUs   string
	PIDs   int
	// User overrides the image's user, as uid:gid.
	User string
	// Interactive attaches standard input.
	Interactive bool
	// Stdin is written to the container's standard input.
	Stdin []byte
	// Timeout, MaxStdout and MaxStderr bound the run.
	Timeout   time.Duration
	MaxStdout int64
	MaxStderr int64
}

// Default resource limits for an engine container.
const (
	DefaultMemory = "2g"
	DefaultCPUs   = "2"
	DefaultPIDs   = 512
)

var (
	namePattern    = regexp.MustCompile(`^sulayi-[a-z0-9][a-z0-9-]{0,100}$`)
	envKeyPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	limitPattern   = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,3})?[kmgKMG]?$`)
	userPattern    = regexp.MustCompile(`^[0-9]{1,10}(:[0-9]{1,10})?$`)
	containerPaths = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
)

// Argv builds the client's argument vector for a run.
func (s RunSpec) Argv() ([]string, error) {
	if !namePattern.MatchString(s.Name) {
		return nil, fmt.Errorf("container name %q is not a Sulayi container name", s.Name)
	}
	if !ValidRef(s.Image) {
		return nil, fmt.Errorf("image reference %q is not pinned by digest", s.Image)
	}
	network := NetworkNone
	if s.JoinNetworkOf != "" {
		if !namePattern.MatchString(s.JoinNetworkOf) {
			return nil, fmt.Errorf("gateway name %q is not a Sulayi container name", s.JoinNetworkOf)
		}
		network = "container:" + s.JoinNetworkOf
	}
	memory, cpus, pids := s.Memory, s.CPUs, s.PIDs
	if memory == "" {
		memory = DefaultMemory
	}
	if cpus == "" {
		cpus = DefaultCPUs
	}
	if pids <= 0 {
		pids = DefaultPIDs
	}
	if !limitPattern.MatchString(memory) || !limitPattern.MatchString(cpus) {
		return nil, fmt.Errorf("resource limits %q and %q are not plain quantities", memory, cpus)
	}

	argv := []string{
		"run", "--rm", "--pull=never", "--name", s.Name,
		"--network", network,
		"--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--memory", memory, "--cpus", cpus, "--pids-limit", strconv.Itoa(pids),
	}
	if s.ReadOnlyRoot {
		argv = append(argv, "--read-only")
	}
	if s.Interactive {
		argv = append(argv, "--interactive")
	}
	if s.User != "" {
		if !userPattern.MatchString(s.User) {
			return nil, fmt.Errorf("user %q is not uid[:gid]", s.User)
		}
		argv = append(argv, "--user", s.User)
	}
	for _, t := range s.Tmpfs {
		if !containerPaths.MatchString(t) {
			return nil, fmt.Errorf("tmpfs path %q is not a plain absolute path", t)
		}
		argv = append(argv, "--tmpfs", t+":rw,nosuid,nodev,size=512m,mode=1777")
	}
	for _, m := range s.Mounts {
		spec, err := m.flag()
		if err != nil {
			return nil, err
		}
		argv = append(argv, "--mount", spec)
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := s.Env[k]
		if !envKeyPattern.MatchString(k) || strings.ContainsAny(v, "\x00\n\r") {
			return nil, fmt.Errorf("container environment entry %q is not allowed", k)
		}
		argv = append(argv, "--env", k+"="+v)
	}
	if s.Entrypoint != "" {
		if !containerPaths.MatchString(s.Entrypoint) {
			return nil, fmt.Errorf("entrypoint %q is not a plain absolute path", s.Entrypoint)
		}
		argv = append(argv, "--entrypoint", s.Entrypoint)
	}
	// Everything after the image is the engine's own argument vector. Nothing
	// a target or an operator supplies can become a client flag, because the
	// client stops parsing at the image.
	argv = append(argv, s.Image)
	argv = append(argv, s.Args...)
	return argv, nil
}

func (m Mount) flag() (string, error) {
	if !filepath.IsAbs(m.Source) {
		return "", fmt.Errorf("mount source %q is not an absolute path", m.Source)
	}
	if !containerPaths.MatchString(m.Target) {
		return "", fmt.Errorf("mount target %q is not a plain absolute path", m.Target)
	}
	// The mount flag is a comma-separated list; a comma or a quote in a path
	// would let a directory name add options.
	if strings.ContainsAny(m.Source, ",\"'\n\r\x00") {
		return "", fmt.Errorf("mount source %q contains a character the runtime cannot take safely", m.Source)
	}
	info, err := os.Lstat(m.Source)
	if err != nil {
		return "", fmt.Errorf("mount source %s cannot be read: %w", m.Source, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("mount source %s is a symbolic link; give the real path", m.Source)
	}
	// A socket, such as the runtime's own, must never reach an engine: a
	// read-only bind does not stop connect().
	if !info.Mode().IsRegular() && !info.IsDir() {
		return "", fmt.Errorf("mount source %s is not a regular file or a directory", m.Source)
	}
	if filepath.Clean(m.Source) == string(filepath.Separator) {
		return "", fmt.Errorf("the root directory cannot be mounted into an engine")
	}
	spec := "type=bind,src=" + m.Source + ",dst=" + m.Target
	if m.ReadOnly {
		spec += ",readonly"
	}
	return spec, nil
}

// Run starts a container, waits for it and removes it.
//
// The container is removed afterwards whatever happened: a cancelled or timed
// out client does not stop the container it started, so removal is explicit
// and runs on a fresh context.
func (r *Runtime) Run(ctx context.Context, s RunSpec) (proc.Result, error) {
	argv, err := s.Argv()
	if err != nil {
		return proc.Result{}, err
	}
	res, runErr := proc.Run(ctx, proc.Spec{
		Name: string(r.Kind) + " run " + s.Name, Path: r.Path, Args: argv, Env: r.env(),
		Stdin: s.Stdin, Timeout: s.Timeout, MaxStdout: s.MaxStdout, MaxStderr: s.MaxStderr,
	})
	if rmErr := r.Remove(s.Name); rmErr != nil && runErr == nil {
		runErr = rmErr
	}
	return res, runErr
}

// Remove force-removes a container by name. A container that is already gone
// is not an error.
func (r *Runtime) Remove(name string) error {
	if !namePattern.MatchString(name) {
		return fmt.Errorf("container name %q is not a Sulayi container name", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), removeTimeout)
	defer cancel()
	res, err := r.run(ctx, "rm", removeTimeout, 4<<10, "rm", "--force", name)
	if err != nil && !strings.Contains(strings.ToLower(res.Stderr), "no such container") {
		return fmt.Errorf("the container %s could not be removed: %v%s", name, err, stderrSuffix(res.Stderr))
	}
	return nil
}

// Command builds a client command for a long-running container, such as the
// gateway, whose standard streams the caller drives. The caller owns the
// process and must call Remove when it is done. Cancelling ctx kills the
// client's process group.
func (r *Runtime) Command(ctx context.Context, s RunSpec) (*exec.Cmd, error) {
	argv, err := s.Argv()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, r.Path, argv...)
	cmd.Env = r.env()
	proc.Isolate(cmd)
	return cmd, nil
}

// HostUser is the uid:gid a container should run as to write files the
// operator can remove, or empty where the runtime maps ownership itself.
//
// Rootful Docker on Linux writes bind-mounted files as the container's user, so
// a root container leaves root-owned files behind. Docker Desktop and rootless
// Podman map ownership to the operator already.
func (r *Runtime) HostUser() string {
	if runtime.GOOS != "linux" || r.Kind != Docker {
		return ""
	}
	return fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
}

func stderrSuffix(s string) string {
	s = proc.Sanitize(s, 300)
	if s == "" {
		return ""
	}
	return ": " + s
}
