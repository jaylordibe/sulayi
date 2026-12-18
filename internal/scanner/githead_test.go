package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGitHeadReadsTheCheckoutsCommit(t *testing.T) {
	dir := t.TempDir()
	git := filepath.Join(dir, ".git")
	if err := os.MkdirAll(filepath.Join(git, "refs", "heads"), 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(git, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	os.WriteFile(filepath.Join(git, "refs", "heads", "main"), []byte("0123456789abcdef0123456789abcdef01234567\n"), 0o600)
	if got, err := GitHead(dir); err != nil || got != "0123456" {
		t.Fatalf("GitHead = %q, %v", got, err)
	}
}

// A third-party rules checkout whose HEAD names a file outside .git must not
// put that file's bytes into the report's provenance.
func TestGitHeadReadsNothingOutsideTheGitDirectory(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("[default]\naws_secret=x\n"), 0o600)
	git := filepath.Join(dir, "rules", ".git")
	if err := os.MkdirAll(git, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(git, "HEAD"), []byte("ref: ../../secret\n"), 0o600)
	if got, err := GitHead(filepath.Join(dir, "rules")); err == nil {
		t.Fatalf("GitHead = %q, want an error for a ref outside .git", got)
	}
	os.WriteFile(filepath.Join(git, "description"), []byte("Unnamed repository\x1b[2J\n"), 0o600)
	os.WriteFile(filepath.Join(git, "HEAD"), []byte("ref: description\n"), 0o600)
	if got, err := GitHead(filepath.Join(dir, "rules")); err == nil {
		t.Fatalf("GitHead = %q, want an error for a ref that is not a commit", got)
	}
	if err := os.Symlink(secret, filepath.Join(git, "link")); err == nil {
		os.WriteFile(filepath.Join(git, "HEAD"), []byte("ref: link\n"), 0o600)
		if got, err := GitHead(filepath.Join(dir, "rules")); err == nil {
			t.Fatalf("GitHead = %q, want an error for a ref that is a link", got)
		}
	}
}
