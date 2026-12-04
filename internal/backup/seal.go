package backup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/keys"
	"github.com/UserXXone/cryptr/internal/stream"
	"github.com/UserXXone/cryptr/internal/textenc"
)

const (
	alphabetInfo   = "cryptr/v1/alphabet"
	defaultMinChar = 2048
	maxMinChars    = int64(1) << 40
)

// SealOptions configures SealPaths.
type SealOptions struct {
	OutDir         string
	MinChars       int64 // <= 0 means 2048
	Paranoid       bool
	RemoveOriginal bool
	Strength       custom.Strength
	Log            io.Writer       // may be nil
	Quiet          bool            // leave the per-file lines out of Log
	Ctx            context.Context // nil means context.Background()
}

func logf(w io.Writer, format string, a ...any) {
	if w != nil {
		fmt.Fprintf(w, format+"\n", a...)
	}
}

// SealPaths seals every regular file in paths (directories recursively) into
// OutDir, returning the number of files sealed. It stops at the first error.
func SealPaths(master *[32]byte, paths []string, o SealOptions) (int, error) {
	if o.MinChars <= 0 {
		o.MinChars = defaultMinChar
	}
	if o.MinChars > maxMinChars {
		return 0, fmt.Errorf("min length %d too large (max %d)", o.MinChars, maxMinChars)
	}
	if err := checkInputs(paths, o.OutDir); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(o.OutDir, 0o755); err != nil {
		return 0, err
	}
	outInfo, err := os.Stat(o.OutDir)
	if err != nil {
		return 0, err
	}
	if es, err := os.ReadDir(o.OutDir); err != nil {
		return 0, err
	} else if len(es) > 0 {
		logf(o.Log, "warning: output directory is not empty; when opening, the newest version of each file wins")
	}
	vk := keys.VolumeKey(master, alphabetInfo)
	alpha := textenc.Alphabet(vk)
	o.Ctx = ctxOr(o.Ctx)

	count := 0
	for _, p := range paths {
		if err := o.Ctx.Err(); err != nil {
			return count, err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return count, fmt.Errorf("%s: %w", p, err)
		}
		switch {
		case info.Mode().IsRegular():
			name, err := topName(p)
			if err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
			if err := sealFile(master, &alpha, p, name, o); err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
			count++
		case info.IsDir():
			abs, err := filepath.Abs(p)
			if err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
			prefix, err := topName(abs)
			if err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
			err = filepath.WalkDir(abs, func(fp string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return werr
				}
				if err := o.Ctx.Err(); err != nil {
					return err
				}
				if d.IsDir() {
					if isDir(d, outInfo) {
						return filepath.SkipDir
					}
					return nil
				}
				if isTempName(d.Name()) {
					logf(o.Log, "skip %s: temporary file", fp)
					return nil
				}
				if !d.Type().IsRegular() {
					logf(o.Log, "skip %s: not a regular file", fp)
					return nil
				}
				rel, rerr := filepath.Rel(abs, fp)
				if rerr != nil {
					return rerr
				}
				name := filepath.ToSlash(rel)
				if prefix != "" {
					name = prefix + "/" + name
				}
				if serr := sealFile(master, &alpha, fp, name, o); serr != nil {
					return fmt.Errorf("%s: %w", fp, serr)
				}
				count++
				return nil
			})
			if err != nil {
				return count, fmt.Errorf("%s: %w", p, err)
			}
		default:
			return count, notFileOrDir(p)
		}
	}
	return count, nil
}

// notFileOrDir is the error for an input named on the command line that is
// neither a regular file nor a directory.
func notFileOrDir(p string) error {
	return fmt.Errorf("%s: not a regular file or directory (symbolic links and special files are not handled)", p)
}

// sameAsOutDir is the error for an input directory that is the output
// directory itself.
func sameAsOutDir(p string) error {
	return fmt.Errorf("%s is the output directory; choose another output directory", p)
}

// isDir reports whether the directory entry d is the directory out (nil:
// never). The check uses the inode, so it holds through symlinks.
func isDir(d fs.DirEntry, out fs.FileInfo) bool {
	if out == nil {
		return false
	}
	info, err := d.Info()
	return err == nil && os.SameFile(info, out)
}

// topName is the first element of the names an input is stored under: the
// base name of a file or directory ("" for the root directory).
func topName(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	name := filepath.Base(abs)
	if name == string(filepath.Separator) || name == "." {
		name = ""
	}
	return name, nil
}

// checkInputs runs before anything is written. It refuses inputs that are
// not regular files or directories, an input directory that is the output
// directory, and inputs that would be stored under the same name (for
// example a/x and b/x).
func checkInputs(paths []string, outDir string) error {
	outInfo, err := os.Stat(outDir)
	if err != nil {
		outInfo = nil // not there yet: cannot be an input
	}
	seen := map[string]string{}
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if !info.Mode().IsRegular() && !info.IsDir() {
			return notFileOrDir(p)
		}
		if outInfo != nil && os.SameFile(info, outInfo) {
			return sameAsOutDir(p)
		}
		name, err := topName(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if name == "" {
			continue
		}
		if prev, ok := seen[name]; ok {
			return fmt.Errorf("%s and %s would both be stored as %q; seal them into separate output directories", prev, p, name)
		}
		seen[name] = p
	}
	return nil
}

func randomName() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// afterSealHook, if set, runs after a sealed file was written and before it
// is verified and the original removed. Only tests set it.
var afterSealHook func(sealedPath, original string)

func sealFile(master *[32]byte, alpha *[85]byte, path, name string, o SealOptions) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	meta := stream.Meta{Name: name, Mode: info.Mode().Perm(), ModTime: info.ModTime(), Size: info.Size()}
	padTo := stream.Plan(meta.Size, len(name), o.MinChars, o.Paranoid)

	outName, err := randomName()
	if err != nil {
		return err
	}
	h := sha256.New()
	err = writeAtomic(o.OutDir, outName, func(w io.Writer) error {
		enc := textenc.NewEncoder(w, alpha)
		// Checked before every chunk: an interrupt stops the seal and the
		// temp file is removed.
		dst := ctxWriter{o.Ctx, enc}
		if err := stream.Seal(dst, master, meta, io.TeeReader(f, h), padTo, o.Strength); err != nil {
			return err
		}
		return enc.Close()
	})
	if err != nil {
		return err
	}
	if !o.Quiet {
		logf(o.Log, "sealed %s -> %s", path, outName)
	}
	sealedPath := filepath.Join(o.OutDir, outName)
	if afterSealHook != nil {
		afterSealHook(sealedPath, path)
	}
	if o.RemoveOriginal {
		var sum [32]byte
		copy(sum[:], h.Sum(nil))
		if err := verifySealed(o.Ctx, sealedPath, master, sum, meta.Size); err != nil {
			if rerr := os.Remove(sealedPath); rerr != nil {
				return fmt.Errorf("verification failed, original kept (removing the sealed copy %s failed: %v): %w", sealedPath, rerr, err)
			}
			return fmt.Errorf("verification failed, original kept and sealed copy removed: %w", err)
		}
		// Keep an original that changed since sealing began: the sealed
		// copy may not hold its current content.
		now, err := os.Lstat(path)
		if err != nil || !os.SameFile(info, now) || now.Size() != info.Size() || !now.ModTime().Equal(info.ModTime()) {
			logf(o.Log, "warning: %s changed during sealing; original kept", path)
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if !o.Quiet {
			logf(o.Log, "removed original %s", path)
		}
	}
	return nil
}

// verifySealed re-opens a sealed file, decrypts it fully and compares the
// SHA-256 and size of the content with the expected values.
func verifySealed(ctx context.Context, sealedPath string, master *[32]byte, want [32]byte, size int64) error {
	f, err := os.Open(sealedPath)
	if err != nil {
		return err
	}
	defer f.Close()
	vk := keys.VolumeKey(master, alphabetInfo)
	alpha := textenc.Alphabet(vk)
	meta, content, err := stream.Open(textenc.NewDecoder(ctxReader{ctxOr(ctx), f}, &alpha), master)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, content)
	if err != nil {
		return err
	}
	if n != size || meta.Size != size {
		return fmt.Errorf("size mismatch: got %d, want %d", n, size)
	}
	if string(h.Sum(nil)) != string(want[:]) {
		return fmt.Errorf("sha-256 mismatch")
	}
	return nil
}
