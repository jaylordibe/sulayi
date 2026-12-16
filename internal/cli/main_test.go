package cli

import (
	"os"
	"testing"

	"github.com/jaylordibe/sulayi/internal/gateway"
)

// Tests run as a build with no gateway image. A release pins one in the
// source, and with it a test that runs an attack would start any engine whose
// image this machine happens to have: tests use no container runtime.
func TestMain(m *testing.M) {
	gateway.Image = ""
	os.Exit(m.Run())
}
