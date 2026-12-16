//go:build unix

package scanner

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// What an engine leaves in its workspace is read only as a bounded regular
// file: a link, a device, a FIFO or an oversized file is refused, promptly.
func TestEngineOutputIsReadOnlyAsABoundedRegularFile(t *testing.T) {
	dir := t.TempDir()
	w := Workspace{Dir: dir}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("host file"), 0o600); err != nil {
		t.Fatal(err)
	}
	plant := map[string]func(string) error{
		"link-to-host": func(p string) error { return os.Symlink(outside, p) },
		"link-to-zero": func(p string) error { return os.Symlink("/dev/zero", p) },
		"fifo":         func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"oversized": func(p string) error {
			f, err := os.Create(p)
			if err != nil {
				return err
			}
			defer f.Close()
			return f.Truncate(MaxStdout + 1)
		},
	}
	for name, plantIt := range plant {
		if err := plantIt(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
		done := runAsync(func() {
			_, err := ReadOutput(w, name)
			if err == nil {
				t.Errorf("%s was read", name)
			}
		})
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("reading %s did not return", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "ok"), []byte("report"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := ReadOutput(w, "ok"); err != nil || string(b) != "report" {
		t.Errorf("a regular report: %q %v", b, err)
	}
	if _, err := ReadOutput(w, "../ok"); err == nil {
		t.Error("a path outside the workspace was accepted")
	}
}

func runAsync(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	return done
}
