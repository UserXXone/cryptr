package livefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/par"
)

// RepairOptions configures Repair.
type RepairOptions struct {
	// DryRun only reports; nothing is changed.
	DryRun bool
	// Backup, if not empty, is a directory outside the folder: before a
	// cipher file is changed, a copy of it goes there under its path in the
	// folder. The directory is created when the first copy is made.
	Backup string
	// Log receives one line per problem found. May be nil.
	Log io.Writer
}

// RepairReport counts what Repair found.
type RepairReport struct {
	Files    int // regular files checked
	Repaired int // files with a torn tail that were (or, in a dry run, would be) cut back and fixed
	Damaged  int // files and entries with damage Repair cannot fix: they need a backup
}

// Repair checks every file of the encrypted folder cipherDir, which must not
// be mounted, and fixes what a crash during a write can leave behind:
//
//   - a torn tail (an append cut short, or blocks after the end that do not
//     open): the file is cut back to its last block that opens, which is
//     re-sealed as the final block;
//   - blocks sealed with the wrong final flag before the new end: re-sealed.
//
// Damage it cannot fix is reported and left in place: blocks inside a file
// that do not open (they read as I/O errors), names that do not decrypt,
// and directories whose dir IV is damaged. A file whose header is incomplete
// holds nothing recoverable and is emptied. Damage Repair cannot fix means
// the data needs restoring from a backup.
func Repair(cipherDir string, master *[32]byte, o RepairOptions) (RepairReport, error) {
	v, err := openCore(cipherDir, master)
	if err != nil {
		return RepairReport{}, err
	}
	lock, err := lockFolder(v.cipherDir, v.names.DirIVName())
	if errors.Is(err, errInUse) {
		return RepairReport{}, fmt.Errorf("%s %v: unmount it first", cipherDir, err)
	}
	if err != nil {
		return RepairReport{}, err
	}
	defer lock.Close()
	if o.Backup != "" {
		b, err := filepath.Abs(o.Backup)
		if err != nil {
			return RepairReport{}, err
		}
		if within(b, v.cipherDir) {
			return RepairReport{}, fmt.Errorf("the backup directory %s must be outside the encrypted folder", o.Backup)
		}
		o.Backup = b
	}
	r := &repairer{v: v, o: o}
	err = r.walk(v.cipherDir, "", v.rootIV)
	return r.rep, err
}

type repairer struct {
	v   *volCore
	o   RepairOptions
	rep RepairReport
}

func (r *repairer) logf(format string, a ...any) {
	if r.o.Log != nil {
		fmt.Fprintf(r.o.Log, format+"\n", a...)
	}
}

// walk checks the cipher directory dir, shown as plain path plain ("" for
// the root), whose names are encrypted under iv.
func (r *repairer) walk(dir, plain string, iv [16]byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == r.v.names.DirIVName() {
			continue
		}
		cpath := filepath.Join(dir, e.Name())
		name, err := r.v.names.Decrypt(iv, e.Name())
		if err != nil {
			r.rep.Damaged++
			r.logf("%s: unknown entry, its name does not decrypt with this key (left in place)", cpath)
			continue
		}
		path := plain + "/" + name
		switch {
		case e.Type().IsDir():
			civ, _, err := r.v.names.ReadDirIV(cpath)
			if err != nil {
				r.rep.Damaged++
				r.logf("%s/: the directory's name key (dir IV) is damaged, so the names inside cannot be read; restore this directory from a backup", path)
				continue
			}
			if err := r.walk(cpath, path, civ); err != nil {
				return err
			}
		case e.Type().IsRegular():
			r.rep.Files++
			if err := r.file(cpath, path); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	return nil
}

// Block states found by file.
const (
	blockOK   = iota // opens with the final flag its position calls for
	blockFlip        // opens only with the other final flag
	blockBad         // does not open
)

// file checks and repairs one cipher file.
func (r *repairer) file(cpath, path string) error {
	mode := os.O_RDWR
	if r.o.DryRun {
		mode = os.O_RDONLY
	}
	f, err := os.OpenFile(cpath, mode, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	cs := fi.Size()
	if cs == 0 {
		return nil
	}
	if cs <= HeaderLen {
		r.rep.Repaired++
		r.logf("%s: incomplete header, nothing is recoverable: %s", path, r.verb("emptied", "would be emptied"))
		return r.change(f, cpath, func() error { return f.Truncate(0) })
	}
	var id [HeaderLen]byte
	if _, err := f.ReadAt(id[:], 0); err != nil {
		return err
	}
	ciph, err := cascade.New(&r.v.master, &id)
	if err != nil {
		return err
	}

	// Layout: full blocks, then a partial last block or a torn fragment too
	// short to be a block.
	body := cs - HeaderLen
	n, rem := body/cipherBlockSize, body%cipherBlockSize
	var fragment int64
	if rem > cascade.BlockOverhead {
		n++
	} else {
		fragment = rem
	}
	ctLen := func(idx int64) int64 {
		if idx == n-1 && fragment == 0 && rem > 0 {
			return rem
		}
		return cipherBlockSize
	}

	states := make([]int, n)
	plains := make([][]byte, n)
	for b := int64(0); b < n; b += maxBatch {
		k := min(maxBatch, n-b)
		end := b + k - 1
		ct := make([]byte, blockOffset(end)+ctLen(end)-blockOffset(b))
		if _, err := f.ReadAt(ct, blockOffset(b)); err != nil {
			return err
		}
		par.Do(int(k), func(j int) error {
			idx := b + int64(j)
			o := int64(j) * cipherBlockSize
			c := ct[o : o+ctLen(idx)]
			final := idx == n-1
			if p, err := ciph.OpenBlock(uint64(idx), final, c); err == nil {
				states[idx], plains[idx] = blockOK, p
			} else if p, err := ciph.OpenBlock(uint64(idx), !final, c); err == nil {
				states[idx], plains[idx] = blockFlip, p
			} else {
				states[idx] = blockBad
			}
			return nil
		})
	}

	g := n - 1 // the new last block: the last one that opens
	for g >= 0 && states[g] == blockBad {
		g--
	}
	var bad []int64 // blocks before g that do not open
	for idx := int64(0); idx < g; idx++ {
		if states[idx] == blockBad {
			bad = append(bad, idx)
		}
	}
	if len(bad) > 0 {
		r.rep.Damaged++
		for _, idx := range bad {
			r.logf("%s: bytes %d-%d do not decrypt (a damaged block, left in place: it reads as an I/O error); restore this file from a backup",
				path, idx*blockSize, (idx+1)*blockSize-1)
		}
	}
	healthy := fragment == 0 && g == n-1 && states[g] == blockOK
	for idx := int64(0); idx < g; idx++ {
		if states[idx] == blockFlip {
			healthy = false
		}
	}
	if healthy {
		return nil
	}

	r.rep.Repaired++
	if g < 0 {
		r.logf("%s: no block decrypts (damaged header or wrong key file?): %s", path, r.verb("emptied", "would be emptied"))
		return r.change(f, cpath, func() error { return f.Truncate(0) })
	}
	newCS := blockOffset(g) + ctLen(g)
	newSize := g*blockSize + int64(len(plains[g]))
	if newCS < cs {
		r.logf("%s: torn tail, %d damaged bytes at the end %s; the file %s %d bytes",
			path, cs-newCS, r.verb("cut off", "would be cut off"), r.verb("now holds", "would hold"), newSize)
	} else {
		r.logf("%s: blocks with a wrong end marker %s", path, r.verb("re-sealed", "would be re-sealed"))
	}
	lo, hi := r.v.strength.LiveRange()
	return r.change(f, cpath, func() error {
		reseal := func(idx int64, final bool) error {
			ct, err := ciph.SealBlock(uint64(idx), final, custom.RandomRounds(lo, hi), plains[idx])
			if err != nil {
				return err
			}
			_, err = f.WriteAt(ct, blockOffset(idx))
			return err
		}
		for idx := int64(0); idx < g; idx++ {
			if states[idx] == blockFlip {
				if err := reseal(idx, false); err != nil {
					return err
				}
			}
		}
		if g != n-1 || states[g] != blockOK {
			if err := reseal(g, true); err != nil {
				return err
			}
		}
		if err := f.Truncate(newCS); err != nil {
			return err
		}
		return f.Sync()
	})
}

func (r *repairer) verb(done, dry string) string {
	if r.o.DryRun {
		return dry
	}
	return done
}

// change backs the cipher file up (if a backup directory is set), then runs
// fix; in a dry run it does nothing.
func (r *repairer) change(f *os.File, cpath string, fix func() error) error {
	if r.o.DryRun {
		return nil
	}
	if r.o.Backup != "" {
		rel, err := filepath.Rel(r.v.cipherDir, cpath)
		if err != nil {
			return err
		}
		dst := filepath.Join(r.o.Backup, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := copyFile(f, dst); err != nil {
			return fmt.Errorf("backup copy: %w", err)
		}
	}
	return fix()
}

// copyFile copies all of f to a new file dst and syncs it.
func copyFile(f *os.File, dst string) error {
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.NewSectionReader(f, 0, 1<<62))
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}
