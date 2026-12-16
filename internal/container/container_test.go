package container

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const testImage = "example.org/engine:1.0@sha256:" +
	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func flagValue(argv []string, flag string) []string {
	var out []string
	for i := 0; i < len(argv)-1; i++ {
		if argv[i] == flag {
			out = append(out, argv[i+1])
		}
	}
	return out
}

func imageIndex(t *testing.T, argv []string) int {
	t.Helper()
	i := slices.Index(argv, testImage)
	if i < 0 {
		t.Fatalf("image missing from %v", argv)
	}
	return i
}

func TestAContainerHasNoNetworkUnlessItJoinsAGateway(t *testing.T) {
	argv, err := RunSpec{Name: "sulayi-x", Image: testImage}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(argv, "--network"); !slices.Equal(got, []string{"none"}) {
		t.Fatalf("network = %v, want exactly [none]", got)
	}

	argv, err = RunSpec{Name: "sulayi-x", Image: testImage, JoinNetworkOf: "sulayi-gw"}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(argv, "--network"); !slices.Equal(got, []string{"container:sulayi-gw"}) {
		t.Fatalf("network = %v, want the gateway's namespace", got)
	}

	// A gateway name cannot smuggle a network mode such as "host".
	for _, bad := range []string{"host", "bridge", "sulayi-gw --privileged", "container:x"} {
		if _, err := (RunSpec{Name: "sulayi-x", Image: testImage, JoinNetworkOf: bad}).Argv(); err == nil {
			t.Errorf("gateway %q was accepted", bad)
		}
	}
}

func TestEveryContainerIsConfined(t *testing.T) {
	argv, err := RunSpec{Name: "sulayi-x", Image: testImage}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--rm", "--pull=never", "--cap-drop=ALL", "--security-opt=no-new-privileges"} {
		if !slices.Contains(argv[:imageIndex(t, argv)], want) {
			t.Errorf("%s missing from %v", want, argv)
		}
	}
	for _, flag := range []string{"--memory", "--cpus", "--pids-limit"} {
		if len(flagValue(argv, flag)) != 1 {
			t.Errorf("%s not set exactly once", flag)
		}
	}
	for _, never := range []string{"--privileged", "--cap-add", "--device", "--pid", "--ipc", "-p", "--publish"} {
		if slices.Contains(argv, never) {
			t.Errorf("%s present in %v", never, argv)
		}
	}
}

func TestOnlyDigestPinnedImagesRun(t *testing.T) {
	for _, bad := range []string{
		"example.org/engine:1.0",
		"example.org/engine:latest",
		"example.org/engine@sha256:short",
		"sha256:" + strings.Repeat("a", 63),
		"sha256:" + strings.Repeat("A", 64),
		"--privileged",
		testImage + " --network host",
	} {
		if _, err := (RunSpec{Name: "sulayi-x", Image: bad}).Argv(); err == nil {
			t.Errorf("image %q was accepted", bad)
		}
	}
	for _, good := range []string{
		testImage,
		"localhost:5000/a/b@sha256:" + strings.Repeat("a", 64),
		"ghcr.io/zaproxy/zaproxy:2.17.1@sha256:" + strings.Repeat("b", 64),
		// A local image's id, which a development build runs its gateway by.
		"sha256:" + strings.Repeat("c", 64),
	} {
		if !ValidRef(good) {
			t.Errorf("image %q was refused", good)
		}
	}
}

func TestEngineArgumentsCannotBecomeClientFlags(t *testing.T) {
	argv, err := RunSpec{
		Name: "sulayi-x", Image: testImage,
		Args: []string{"--network", "host", "--privileged"},
	}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	i := imageIndex(t, argv)
	if got := flagValue(argv[:i], "--network"); !slices.Equal(got, []string{"none"}) {
		t.Fatalf("client flags before the image = %v", argv[:i])
	}
	if !slices.Equal(argv[i+1:], []string{"--network", "host", "--privileged"}) {
		t.Fatalf("engine arguments = %v", argv[i+1:])
	}
}

func TestHostileMountsAndEnvironmentAreRefused(t *testing.T) {
	dir := t.TempDir()
	comma := filepath.Join(dir, "a,dst=etc")
	if err := os.Mkdir(comma, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}

	for name, m := range map[string]Mount{
		"relative source": {Source: "src", Target: "/src"},
		"comma in source": {Source: comma, Target: "/src"},
		"symlink source":  {Source: link, Target: "/src"},
		"relative target": {Source: dir, Target: "src"},
		"option target":   {Source: dir, Target: "/src,readonly=false"},
		"missing source":  {Source: filepath.Join(dir, "nope"), Target: "/src"},
	} {
		if _, err := (RunSpec{Name: "sulayi-x", Image: testImage, Mounts: []Mount{m}}).Argv(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	for k, v := range map[string]string{"A B": "x", "A": "x\ny", "-e": "x"} {
		if _, err := (RunSpec{Name: "sulayi-x", Image: testImage, Env: map[string]string{k: v}}).Argv(); err == nil {
			t.Errorf("environment %q=%q was accepted", k, v)
		}
	}

	argv, err := RunSpec{Name: "sulayi-x", Image: testImage,
		Mounts: []Mount{{Source: dir, Target: "/src", ReadOnly: true}}}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if got := flagValue(argv, "--mount"); len(got) != 1 || !strings.HasSuffix(got[0], ",readonly") {
		t.Fatalf("mount = %v", got)
	}
}

func TestContainerNamesAreSulayis(t *testing.T) {
	for _, bad := range []string{"", "engine", "sulayi-", "sulayi-A", "sulayi-x;rm"} {
		if _, err := (RunSpec{Name: bad, Image: testImage}).Argv(); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
}

func TestTheClientNeverSeesTheOperatorsRegistryLogins(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", "/home/operator/.docker")
	t.Setenv("REGISTRY_AUTH_FILE", "/home/operator/auth.json")
	t.Setenv("GITHUB_TOKEN", "secret")
	r := &Runtime{Kind: Docker, configDir: t.TempDir()}
	env := r.env()
	for _, e := range env {
		if strings.Contains(e, "/home/operator") || strings.HasPrefix(e, "GITHUB_TOKEN=") {
			t.Errorf("client environment carries %q", e)
		}
	}
	if !slices.Contains(env, "DOCKER_CONFIG="+r.configDir) {
		t.Errorf("DOCKER_CONFIG is not the private directory: %v", env)
	}
}

// A socket — the runtime's own above all — and the root directory never reach
// an engine: a read-only bind does not stop connect().
func TestSocketsAndTheRootAreNeverMounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("engines run in Linux containers; this test needs a Unix socket path under /tmp")
	}
	dir, err := os.MkdirTemp("/tmp", "sk") // short: socket paths are length-limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	defer l.Close()
	for _, src := range []string{sock, "/"} {
		if _, err := (Mount{Source: src, Target: "/src", ReadOnly: true}).flag(); err == nil {
			t.Errorf("%s was accepted as a mount source", src)
		}
	}
}
