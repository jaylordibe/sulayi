//go:build !unix

package scanner

import "os"

// openFileNoFollow relies on the Lstat check where O_NOFOLLOW is unavailable.
func openFileNoFollow(path string) (*os.File, error) { return os.Open(path) }
