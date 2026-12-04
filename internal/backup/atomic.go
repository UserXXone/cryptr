// Package backup seals and opens real files and directory trees.
package backup

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// tempPrefix starts the names of temp files. It is neutral on purpose: a
// leftover temp file does not reveal which program wrote it.
const tempPrefix = ".tmp-"

// isTempName reports whether name looks like one of our temp files:
// tempPrefix followed by the digits os.CreateTemp puts in place of "*".
func isTempName(name string) bool {
	rest, ok := strings.CutPrefix(name, tempPrefix)
	if !ok || rest == "" {
		return false
	}
	for _, c := range rest {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ctxOr returns ctx, or context.Background() if ctx is nil.
func ctxOr(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// ctxReader fails every Read once ctx is done, so that a long copy stops
// part-way when the user interrupts it.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// ctxWriter fails every Write once ctx is done.
type ctxWriter struct {
	ctx context.Context
	w   io.Writer
}

func (c ctxWriter) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.w.Write(p)
}

// writeAtomic writes dir/final via a temp file in dir: fill, fsync, rename,
// then fsync the directory. On any error the temp file is removed and the
// final name is left untouched. The writer passed to fill is the *os.File.
func writeAtomic(dir string, final string, fill func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(dir, tempPrefix+"*")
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
