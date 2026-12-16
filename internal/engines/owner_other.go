//go:build !unix

package engines

import "os"

// ownedByCurrentUser has no portable answer outside Unix; the mode check
// still applies.
func ownedByCurrentUser(os.FileInfo) bool { return true }
