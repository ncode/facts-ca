package atomicfile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")

	if err := WriteFile(p, []byte("A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "A" {
		t.Fatalf("content = %q, want A", b)
	}
	if runtime.GOOS != "windows" { // Windows file modes reflect only the read-only bit
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %o, want 600", fi.Mode().Perm())
		}
	}

	// Overwrite atomically, and leave no temp file behind.
	if err := WriteFile(p, []byte("BB"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "BB" {
		t.Fatalf("content = %q, want BB", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("directory has %d entries, want 1 (temp residue)", len(ents))
	}
}

// TestWriteFileLeavesOriginalOnFailure proves an interrupted/failed write never
// replaces a good file with a truncated one: a failed write leaves the prior
// contents intact and no temp file behind.
func TestWriteFileLeavesOriginalOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("directory-permission failure injection is POSIX-specific")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // no write => temp create fails
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	err := WriteFile(p, []byte("new"), 0o644)
	_ = os.Chmod(dir, 0o755)
	if err == nil {
		t.Fatal("WriteFile succeeded on an unwritable directory")
	}
	if b, _ := os.ReadFile(p); string(b) != "orig" {
		t.Fatalf("original was modified: %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("directory has %d entries, want 1 (temp residue)", len(ents))
	}
}
