// Package atomicfile writes a file so a crash or a failed write never leaves a
// truncated or partial file in place of a valid one — the durability the CA and
// agent stores need for serials, CRLs, keys and certificates.
package atomicfile

import (
	"os"
	"path/filepath"
)

// WriteFile atomically writes data to path with mode perm. It writes a temp file
// in the same directory (so the final rename is on one filesystem), fsyncs it,
// renames it over path, then fsyncs the directory so the rename itself is
// durable. On any error the target is left untouched. os.CreateTemp opens the
// temp at 0600, so a key (perm 0600) is never briefly world-readable.
func WriteFile(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil && tmp != "" {
			_ = f.Close()      // no-op if already closed
			_ = os.Remove(tmp) // don't leave a stray temp behind on failure
		}
	}()
	if err = f.Chmod(perm); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	tmp = "" // renamed onto the target; the deferred cleanup must not touch it
	// Best-effort directory fsync so the rename entry survives a crash. It is
	// intentionally not fatal: the file's own contents were already fsynced (the
	// guarantee callers rely on), and syncing a directory handle is not portable
	// — on Windows FlushFileBuffers fails on a read-only directory handle, so
	// surfacing it would break every write there.
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
