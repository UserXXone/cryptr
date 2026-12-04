package backup

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/UserXXone/cryptr/internal/keys"
	"github.com/UserXXone/cryptr/internal/stream"
	"github.com/UserXXone/cryptr/internal/textenc"
)

// OpenOptions configures OpenPaths.
type OpenOptions struct {
	OutDir string
	Force  bool
	Log    io.Writer // may be nil
}

// OpenPaths restores every sealed file in paths (directories recursively)
// into OutDir, returning the number restored. It stops at the first error.
func OpenPaths(master *[32]byte, paths []string, o OpenOptions) (int, error) {
	vk := keys.VolumeKey(master, alphabetInfo)
	alpha := textenc.Alphabet(vk)
	absOut, err := filepath.Abs(o.OutDir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return count, fmt.Errorf("%s: %w", p, err)
		}
		switch {
		case info.Mode().IsRegular():
			if err := openFile(master, &alpha, p, o); err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
			count++
		case info.IsDir():
			err := filepath.WalkDir(p, func(fp string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return werr
				}
				if d.IsDir() {
					if abs, e := filepath.Abs(fp); e == nil && abs == absOut {
						return filepath.SkipDir
					}
					return nil
				}
				if strings.HasPrefix(d.Name(), ".cryptr-") {
					return nil
				}
				if !d.Type().IsRegular() {
					logf(o.Log, "skip %s: not a regular file", fp)
					return nil
				}
				if oerr := openFile(master, &alpha, fp, o); oerr != nil {
					return fmt.Errorf("%s: %w", fp, oerr)
				}
				count++
				return nil
			})
			if err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
		default:
			logf(o.Log, "skip %s: not a regular file", p)
		}
	}
	return count, nil
}

func safeName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("unsafe stored name: empty")
	case strings.ContainsRune(name, 0):
		return fmt.Errorf("unsafe stored name: contains NUL")
	case strings.HasPrefix(name, "/") || filepath.IsAbs(filepath.FromSlash(name)):
		return fmt.Errorf("unsafe stored name %q: absolute path", name)
	case !filepath.IsLocal(filepath.FromSlash(name)) || filepath.Clean(filepath.FromSlash(name)) == ".":
		return fmt.Errorf("unsafe stored name %q: escapes output directory", name)
	}
	return nil
}

func openFile(master *[32]byte, alpha *[85]byte, path string, o OpenOptions) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	meta, content, err := stream.Open(textenc.NewDecoder(f, alpha), master)
	if err != nil {
		return err
	}
	if err := safeName(meta.Name); err != nil {
		return err
	}
	target := filepath.Join(o.OutDir, filepath.FromSlash(meta.Name))
	if _, err := os.Lstat(target); err == nil {
		if !o.Force {
			return fmt.Errorf("%s already exists (use force to overwrite)", target)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	err = writeAtomic(dir, filepath.Base(target), func(w io.Writer) error {
		n, err := io.Copy(w, content) // returns only after full authentication (EOF)
		if err != nil {
			return err
		}
		if n != meta.Size {
			return fmt.Errorf("size mismatch: got %d, want %d", n, meta.Size)
		}
		tf, ok := w.(*os.File)
		if !ok {
			return fmt.Errorf("internal: writer is not a file")
		}
		if err := tf.Chmod(meta.Mode.Perm()); err != nil {
			return err
		}
		return os.Chtimes(tf.Name(), meta.ModTime, meta.ModTime)
	})
	if err != nil {
		return err
	}
	logf(o.Log, "opened %s -> %s", path, target)
	return nil
}
