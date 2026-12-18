package scanner

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// GitHead reads the short commit a checkout is at, without running git. It is
// provenance for an operator-supplied rule or template directory, which may
// come from a third party, so it reads only regular files inside that
// checkout's .git directory: a HEAD whose ref points elsewhere, through ".."
// or a link, or at a FIFO, yields an error rather than another file's bytes or
// a blocked run.
func GitHead(dir string) (string, error) {
	root, err := os.OpenRoot(filepath.Join(dir, ".git"))
	if err != nil {
		return "", err
	}
	defer root.Close()
	line, err := readSmallRegular(root, "HEAD")
	if err != nil {
		return "", err
	}
	if ref, ok := strings.CutPrefix(line, "ref: "); ok {
		if line, err = readSmallRegular(root, filepath.FromSlash(ref)); err != nil {
			return "", err
		}
	}
	if !commitPattern.MatchString(line) {
		return "", errors.New("no commit")
	}
	return line[:7], nil
}

// commitPattern is a full SHA-1 or SHA-256 object name.
var commitPattern = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func readSmallRegular(root *os.Root, name string) (string, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
