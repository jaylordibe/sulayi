//go:build unix

package engines

import (
	"os"
	"syscall"
)

// writableByOthers reports group or world write permission.
func writableByOthers(info os.FileInfo) bool { return info.Mode().Perm()&0o022 != 0 }

func ownedByCurrentUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == os.Getuid()
}
