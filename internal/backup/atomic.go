// Package backup seals and opens real files and directory trees.
package backup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// writeAtomic writes dir/final via a temp file in dir: fill, fsync, rename,
// then fsync the directory. On any error the temp file is removed and the
// final name is left untouched. The writer passed to fill is the *os.File.
func writeAtomic(dir string, final string, fill func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(dir, ".cryptr-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	closed := false
	defer func() {
		if err != nil {
			if !closed {
				f.Close()
			}
			os.Remove(tmp)
		}
	}()
	if err = fill(f); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	closed = true
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, final)); err != nil {
		return err
	}
	// The file is in place; a failed directory sync cannot be undone by
	// removing the temp name, so only report it.
	d, derr := os.Open(dir)
	if derr != nil {
		return fmt.Errorf("sync dir: %w", derr)
	}
	defer d.Close()
	if serr := d.Sync(); serr != nil {
		return fmt.Errorf("sync dir: %w", serr)
	}
	return nil
}
