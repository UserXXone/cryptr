package backup

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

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

// sealedInput is one sealed file found among the inputs of OpenPaths.
type sealedInput struct {
	path string
	meta stream.Meta // from its header
}

// OpenPaths restores every sealed file in paths (directories recursively)
// into OutDir, returning the number restored. It first reads the header of
// every input (decrypting only the first chunk); when several sealed files
// hold the same stored name, only the one with the newest modification time
// is restored and the others are reported on Log; if the newest time is
// shared, it fails without restoring anything. Then it restores, stopping
// at the first error.
func OpenPaths(master *[32]byte, paths []string, o OpenOptions) (int, error) {
	vk := keys.VolumeKey(master, alphabetInfo)
	alpha := textenc.Alphabet(vk)
	files, err := findSealed(paths, o)
	if err != nil {
		return 0, err
	}
	inputs := make([]sealedInput, len(files))
	for i, p := range files {
		meta, err := readHeader(master, &alpha, p)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", p, err)
		}
		inputs[i] = sealedInput{path: p, meta: meta}
	}
	winners, err := newestVersions(inputs, o.Log)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, in := range winners {
		if err := openFile(master, &alpha, in, o); err != nil {
			return count, fmt.Errorf("%s: %w", in.path, err)
		}
		count++
	}
	return count, nil
}

// findSealed lists the sealed files in paths, walking directories, in order.
// A file reached twice (same inode) is listed once.
func findSealed(paths []string, o OpenOptions) ([]string, error) {
	absOut, err := filepath.Abs(o.OutDir)
	if err != nil {
		return nil, err
	}
	type inode struct{ dev, ino uint64 }
	seen := map[inode]bool{}
	var files []string
	add := func(p string, info fs.FileInfo) {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			k := inode{uint64(st.Dev), st.Ino}
			if seen[k] {
				return
			}
			seen[k] = true
		}
		files = append(files, p)
	}
	for _, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		switch {
		case info.Mode().IsRegular():
			add(p, info)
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
				info, err := d.Info()
				if err != nil {
					return err
				}
				add(fp, info)
				return nil
			})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		default:
			logf(o.Log, "skip %s: not a regular file", p)
		}
	}
	return files, nil
}

// readHeader authenticates and parses the header of the sealed file at
// path, without decrypting its content, and checks the stored name.
func readHeader(master *[32]byte, alpha *[85]byte, path string) (stream.Meta, error) {
	f, err := os.Open(path)
	if err != nil {
		return stream.Meta{}, err
	}
	defer f.Close()
	meta, _, err := stream.Open(textenc.NewDecoder(f, alpha), master)
	if err != nil {
		return stream.Meta{}, err
	}
	if err := safeName(meta.Name); err != nil {
		return stream.Meta{}, err
	}
	return meta, nil
}

// newestVersions keeps, for every stored name, the input with the newest
// modification time, in input order, and logs a warning naming the sealed
// files it skips. A tie for the newest time is an error.
func newestVersions(inputs []sealedInput, log io.Writer) ([]sealedInput, error) {
	byName := map[string][]int{}
	for i, in := range inputs {
		byName[in.meta.Name] = append(byName[in.meta.Name], i)
	}
	keep := make([]bool, len(inputs))
	for _, in := range inputs {
		idx := byName[in.meta.Name]
		if idx == nil {
			continue // name already handled
		}
		delete(byName, in.meta.Name)
		best := idx[0]
		for _, i := range idx[1:] {
			if inputs[i].meta.ModTime.After(inputs[best].meta.ModTime) {
				best = i
			}
		}
		var skipped []string
		for _, i := range idx {
			if i == best {
				continue
			}
			if inputs[i].meta.ModTime.Equal(inputs[best].meta.ModTime) {
				return nil, fmt.Errorf("%s and %s both hold %q with the same modification time, so the newer one cannot be told; nothing was restored (open one of them on its own)",
					inputs[best].path, inputs[i].path, in.meta.Name)
			}
			skipped = append(skipped, inputs[i].path)
		}
		keep[best] = true
		if len(skipped) > 0 {
			logf(log, "warning: %d sealed files hold %q; restoring the newest, %s; skipped older: %s",
				len(idx), in.meta.Name, inputs[best].path, strings.Join(skipped, ", "))
		}
	}
	var out []sealedInput
	for i, in := range inputs {
		if keep[i] {
			out = append(out, in)
		}
	}
	return out, nil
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

// openFile restores the sealed file in.path, whose header was read as
// in.meta.
func openFile(master *[32]byte, alpha *[85]byte, in sealedInput, o OpenOptions) error {
	path := in.path
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	meta, content, err := stream.Open(textenc.NewDecoder(f, alpha), master)
	if err != nil {
		return err
	}
	if meta.Name != in.meta.Name || !meta.ModTime.Equal(in.meta.ModTime) {
		return fmt.Errorf("sealed file changed while opening")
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
