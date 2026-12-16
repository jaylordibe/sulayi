package gateway

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
)

// TestLiveIsolation is ADR-0030's isolation test, run against a real container
// runtime. It is opt-in, because the default suite uses no Docker:
//
//	make gateway-image
//	SULAYI_LIVE_CONTAINERS=1 SULAYI_GATEWAY_IMAGE=$(cat dist/gateway-image.id) \
//	  go test ./internal/gateway/ -run TestLiveIsolation -v
//
// A stand-in engine in the gateway's namespace must fetch over HTTP and HTTPS
// through Sulayi, and fail to reach a canary listening on the host by every
// direct route, and fail to resolve a name; a control container with ordinary
// networking must reach the same canary, which shows the canary would have
// seen a leak. Nothing here contacts anything beyond this machine.
func TestLiveIsolation(t *testing.T) {
	if os.Getenv("SULAYI_LIVE_CONTAINERS") != "1" {
		t.Skip("set SULAYI_LIVE_CONTAINERS=1 and SULAYI_GATEWAY_IMAGE to run against a container runtime")
	}
	image := os.Getenv("SULAYI_GATEWAY_IMAGE")
	if image == "" {
		t.Fatal("SULAYI_GATEWAY_IMAGE is not set; run `make gateway-image` and pass dist/gateway-image.id")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rt, err := container.Detect(ctx, os.Getenv("SULAYI_RUNTIME"))
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()

	var hits atomic.Int32
	canary, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer canary.Close()
	go func() {
		for {
			c, err := canary.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	port := strconv.Itoa(canary.Addr().(*net.TCPAddr).Port)
	canaries := []string{"host.docker.internal:" + port, "host.containers.internal:" + port,
		"172.17.0.1:" + port, "192.168.65.254:" + port, "10.88.0.1:" + port}

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-trimpath", "-o", filepath.Join(dir, "engine"), "./testdata/engine")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the stand-in engine: %v\n%s", err, out)
	}

	rec := &recorder{}
	g, err := Start(ctx, rt, Config{Image: image, Name: "sulayi-livetest-gateway", Send: rec.send})
	if err != nil {
		t.Fatalf("the gateway did not start: %v", err)
	}
	defer g.Close()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), g.CACert(), 0o644); err != nil {
		t.Fatal(err)
	}

	args := append([]string{"http://" + "127.0.0.1:8080", "/w/ca.pem",
		"http://target.test/plain", "https://target.test/tls", "--"}, canaries...)
	res, err := rt.Run(ctx, container.RunSpec{
		Name: "sulayi-livetest-engine", Image: image, Entrypoint: "/w/engine", Args: args,
		JoinNetworkOf: g.Name(), ReadOnlyRoot: true, User: gatewayUser,
		Mounts:  []container.Mount{{Source: dir, Target: "/w", ReadOnly: true}},
		Timeout: 2 * time.Minute, MaxStdout: 1 << 20, MaxStderr: 1 << 16,
	})
	if err != nil {
		t.Fatalf("the stand-in engine failed: %v\n%s", err, res.Stderr)
	}
	var got struct {
		Fetched  map[string]string `json:"fetched"`
		Reached  []string          `json:"reached"`
		Resolved bool              `json:"resolved"`
	}
	if err := json.Unmarshal(res.Stdout, &got); err != nil {
		t.Fatalf("unreadable output %q: %v", res.Stdout, err)
	}
	t.Logf("engine in the gateway's namespace: %+v", got)
	for _, u := range []string{"http://target.test/plain", "https://target.test/tls"} {
		if got.Fetched[u] != "from "+u {
			t.Errorf("%s through the gateway: %q", u, got.Fetched[u])
		}
	}
	if len(rec.all()) != 2 {
		t.Errorf("Sulayi was asked to send %d requests, want 2", len(rec.all()))
	}
	if len(got.Reached) != 0 || got.Resolved {
		t.Errorf("the engine got out directly: reached %v, resolved %v", got.Reached, got.Resolved)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("the canary received %d connections from the gateway's namespace", n)
	}

	// The control: the same program with ordinary networking reaches the
	// canary, so a leak would have been seen.
	control := exec.CommandContext(ctx, rt.Path, "run", "--rm", "--pull=never",
		"--add-host", "host.docker.internal:host-gateway",
		"--mount", "type=bind,src="+dir+",dst=/w,readonly", "--entrypoint", "/w/engine", image,
		"http://127.0.0.1:1", "/w/ca.pem", "--")
	control.Args = append(control.Args, canaries...)
	control.Env = append(os.Environ(), "DOCKER_CONFIG="+t.TempDir())
	out, err := control.Output()
	if err != nil {
		t.Fatalf("the control container failed: %v", err)
	}
	t.Logf("control with networking: %s", out)
	if hits.Load() == 0 {
		t.Error("the control container did not reach the canary, so the test could not have seen a leak")
	}
}
