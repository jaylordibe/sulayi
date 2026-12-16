//go:build !unix

package engines

import "os"

// writableByOthers has no answer from mode bits outside Unix: on Windows, Go
// reports every directory as 0777 and access is decided by its ACL, so the
// check refused every engines directory and engines could not run at all. The
// default directory is under the user's own profile, which only that user can
// write; a SULAYI_ENGINES_DIR elsewhere is the operator's to keep private.
func writableByOthers(os.FileInfo) bool { return false }

// ownedByCurrentUser has no portable answer outside Unix either.
func ownedByCurrentUser(os.FileInfo) bool { return true }
