package cli

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/gateway"
)

type images struct {
	present bool
	pulled  []string
}

func (i *images) ImagePresent(context.Context, string) (bool, error) { return i.present, nil }
func (i *images) Pull(_ context.Context, ref string) error {
	i.pulled = append(i.pulled, ref)
	return nil
}

// Installing an engine that reaches the target through the gateway fetches the
// gateway too: nothing else does, and without it the engine cannot run.
func TestInstallingANetworkEnginePullsTheGateway(t *testing.T) {
	reg, err := engines.Load()
	if err != nil {
		t.Fatal(err)
	}
	pinned := gateway.Image
	t.Cleanup(func() { gateway.Image = pinned })
	gateway.Image = "ghcr.io/example/sulayi-gateway@sha256:" + fmt.Sprintf("%064d", 1)
	quiet := func(string, ...any) {}

	for _, ids := range [][]string{{"zap"}, {"trivy", "nuclei@3.11.1"}, {"schemathesis"}} {
		rt := &images{}
		if err := ensureGateway(context.Background(), rt, reg, ids, quiet); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(rt.pulled, []string{gateway.Image}) {
			t.Errorf("installing %v pulled %v, want the pinned gateway", ids, rt.pulled)
		}
	}

	rt := &images{}
	if err := ensureGateway(context.Background(), rt, reg, []string{"trivy", "gitleaks", "opengrep"}, quiet); err != nil {
		t.Fatal(err)
	}
	if len(rt.pulled) != 0 {
		t.Errorf("source engines alone pulled %v", rt.pulled)
	}

	rt = &images{present: true}
	if err := ensureGateway(context.Background(), rt, reg, []string{"zap"}, quiet); err != nil || len(rt.pulled) != 0 {
		t.Errorf("a present gateway was pulled again: %v %v", rt.pulled, err)
	}

	gateway.Image = "sha256:" + fmt.Sprintf("%064d", 2)
	if err := ensureGateway(context.Background(), &images{}, reg, []string{"zap"}, quiet); err == nil {
		t.Error("a missing local image id was not reported")
	}
}
