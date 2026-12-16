package scanner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadOutput reads a report an engine wrote into its workspace.
//
// The workspace is mounted read-write into the container, so whatever is at
// that path was put there by the engine and is untrusted: it may be a link to
// a file outside the workspace or to a device, a FIFO that never ends, or a
// file too large to hold. Only a regular file, opened without following a
// link, is read, and no more than MaxStdout of it, the same bound as an
// engine's standard output; a larger one is refused, never cut.
func ReadOutput(w Workspace, name string) ([]byte, error) {
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil, fmt.Errorf("an engine output name must be a plain file name")
	}
	f, err := openNoFollow(filepath.Join(w.Dir, name))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("the engine's output is not a regular file")
	}
	if st.Size() > MaxStdout {
		return nil, fmt.Errorf("the engine's output is larger than %d bytes", MaxStdout)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxStdout+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > MaxStdout {
		return nil, fmt.Errorf("the engine's output is larger than %d bytes", MaxStdout)
	}
	return data, nil
}

// errNoFollow is what openNoFollow returns for a link.
var errNoFollow = errors.New("the engine's output is a link, which is not followed")

// openNoFollow opens a path that must not be a link. A FIFO is opened
// without blocking, so the regular-file check can refuse it.
func openNoFollow(path string) (*os.File, error) {
	if fi, err := os.Lstat(path); err != nil {
		return nil, err
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return nil, errNoFollow
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("the engine's output is not a regular file")
	}
	return openFileNoFollow(path)
}
