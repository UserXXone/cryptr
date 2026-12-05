package backup

import (
	"context"
	"errors"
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
	Log    io.Writer       // may be nil
	Quiet  bool            // leave the per-file lines out of Log
	Ctx    context.Context // nil means context.Background()
	// KeepGoing reports a sealed file that cannot be restored on Log and
	// goes on with the others; OpenPaths then returns a *PartialError.
	KeepGoing bool
}

// PartialError is returned by OpenPaths with KeepGoing when some sealed
// files could not be restored; the others were.
type PartialError struct{ Failed int }

func (e *PartialError) Error() string {
	return fmt.Sprintf("%d sealed file(s) could not be restored (see the messages above)", e.Failed)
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
// at the first error. With KeepGoing, failures are logged and skipped
// instead, and a *PartialError counts them at the end.
func OpenPaths(master *[32]byte, paths []string, o OpenOptions) (int, error) {
	vk := keys.VolumeKey(master, alphabetInfo)
	alpha := textenc.Alphabet(vk)
	o.Ctx = ctxOr(o.Ctx)
	files, err := findSealed(paths, o)
	if err != nil {
		return 0, err
	}
	failed := 0
	// fail reports err and returns nil when going on, else err.
	fail := func(err error) error {
		if !o.KeepGoing || o.Ctx.Err() != nil {
			return err
		}
		failed++
		logf(o.Log, "error: %v", err)
		return nil
	}
	inputs := make([]sealedInput, 0, len(files))
	for _, p := range files {
		if err := o.Ctx.Err(); err != nil {
			return 0, err
		}
		meta, err := readHeader(o.Ctx, master, &alpha, p)
		if err != nil {
			if err := fail(pathError(p, err)); err != nil {
				return 0, err
			}
			continue
		}
		inputs = append(inputs, sealedInput{path: p, meta: meta})
	}
	winners, err := newestVersions(inputs, o.Log, fail)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, in := range winners {
		if err := o.Ctx.Err(); err != nil {
			return count, err
		}
		if err := openFile(master, &alpha, in, o); err != nil {
			if err := fail(pathError(in.path, err)); err != nil {
				return count, err
			}
			continue
		}
		count++
	}
	if failed > 0 {
		return count, &PartialError{Failed: failed}
	}
	return count, nil
}

// decryptError marks a sealed file that could not be decoded or
// authenticated. With the right key file this only happens to damaged files
// and files that are not cryptr sealed files.
type decryptError struct{ err error }

func (e *decryptError) Error() string {
	return "wrong key file, or the file is damaged or not a cryptr sealed file: " + e.err.Error()
}

func (e *decryptError) Unwrap() error { return e.err }

// notDecryptable returns ctx's error if the user interrupted (the read
// failed because of that), and err marked as a decryptError otherwise.
func notDecryptable(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	return &decryptError{err}
}

// pathError puts the sealed file's path in front of err.
func pathError(path string, err error) error {
	var de *decryptError
	if errors.As(err, &de) {
		return fmt.Errorf("cannot decrypt %s: %w", path, err)
	}
	return fmt.Errorf("%s: %w", path, err)
}

// readError marks an error that came from reading the sealed file (as
// opposed to writing the restored one).
type readError struct{ err error }

func (e *readError) Error() string { return e.err.Error() }
func (e *readError) Unwrap() error { return e.err }

type markedReader struct{ r io.Reader }

func (m markedReader) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	if err != nil && err != io.EOF {
		err = &readError{err}
	}
	return n, err
}

// findSealed lists the sealed files in paths, walking directories, in order.
// A file reached twice (same inode) is listed once.
func findSealed(paths []string, o OpenOptions) ([]string, error) {
	outInfo, err := os.Stat(o.OutDir)
	if err != nil {
		outInfo = nil // not there yet: cannot be an input
	}
	seen := map[int64][]fs.FileInfo{} // by size, to compare few files
	var files []string
	add := func(p string, info fs.FileInfo) {
		for _, prev := range seen[info.Size()] {
			if os.SameFile(prev, info) {
				return
			}
		}
		seen[info.Size()] = append(seen[info.Size()], info)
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
			if outInfo != nil && os.SameFile(info, outInfo) {
				return nil, sameAsOutDir(p)
			}
			err := filepath.WalkDir(p, func(fp string, d fs.DirEntry, werr error) error {
				if werr != nil {
					return werr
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
			return nil, notFileOrDir(p)
		}
	}
	return files, nil
}

// readHeader authenticates and parses the header of the sealed file at
// path, without decrypting its content, and checks the stored name.
func readHeader(ctx context.Context, master *[32]byte, alpha *[85]byte, path string) (stream.Meta, error) {
	f, err := os.Open(path)
	if err != nil {
		return stream.Meta{}, err
	}
	defer f.Close()
	meta, _, err := stream.Open(textenc.NewDecoder(ctxReader{ctx, f}, alpha), master)
	if err != nil {
		return stream.Meta{}, notDecryptable(ctx, err)
	}
	if err := safeName(meta.Name); err != nil {
		return stream.Meta{}, err
	}
	return meta, nil
}

// newestVersions keeps, for every stored name, the input with the newest
// modification time, in input order, and logs a warning naming the sealed
// files it skips. A tie for the newest time is an error, passed to fail: if
// fail returns nil, that name is skipped and the others are kept.
func newestVersions(inputs []sealedInput, log io.Writer, fail func(error) error) ([]sealedInput, error) {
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
		tie := false
		for _, i := range idx {
			if i == best {
				continue
			}
			if inputs[i].meta.ModTime.Equal(inputs[best].meta.ModTime) {
				err := fmt.Errorf("%s and %s both hold %q with the same modification time, so the newer one cannot be told; nothing was restored for it (open one of them on its own)",
					inputs[best].path, inputs[i].path, in.meta.Name)
				if err := fail(err); err != nil {
					return nil, err
				}
				tie = true
				break
			}
			skipped = append(skipped, inputs[i].path)
		}
		if tie {
			continue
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
	meta, content, err := stream.Open(textenc.NewDecoder(ctxReader{o.Ctx, f}, alpha), master)
	if err != nil {
		return notDecryptable(o.Ctx, err)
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
		n, err := io.Copy(w, markedReader{content}) // returns only after full authentication (EOF)
		var re *readError
		if errors.As(err, &re) {
			return notDecryptable(o.Ctx, re.err)
		}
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
	if !o.Quiet {
		logf(o.Log, "opened %s -> %s", path, target)
	}
	return nil
}
