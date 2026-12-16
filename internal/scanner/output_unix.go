//go:build unix

package scanner

import (
	"errors"
	"os"
	"syscall"
)

// openFileNoFollow refuses a link swapped in after the Lstat, and does not
// block on a FIFO swapped in the same way.
func openFileNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errNoFollow
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
