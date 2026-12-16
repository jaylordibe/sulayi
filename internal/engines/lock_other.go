//go:build !unix

package engines

// lockFile is a no-op where advisory locks are not portable; concurrent
// installs there can lose a state entry, which the next install restores.
func lockFile(string) (func(), error) { return func() {}, nil }
