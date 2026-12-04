package livefs

// This file holds what every front-end of live mode shares: creating an
// encrypted folder and opening it with a key.

import (
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/UserXXone/cryptr/internal/custom"
)

// ErrNotVolume means a directory has no root dir IV this key can open: the
// key is wrong, or the directory was never set up with Init.
var ErrNotVolume = errors.New("wrong key or not a cryptr folder")

// FormatVersion is the on-disk format of encrypted folders this version
// writes and reads. It is stored in the root dir IV.
const FormatVersion = 2

// Init prepares cipherDir as an empty encrypted folder: it creates the
// directory (0700) if it is missing, refuses a non-empty one, and writes the
// root dir IV, whose authenticated payload carries two extra bytes: the
// strength s and FormatVersion.
func Init(cipherDir string, master *[32]byte, s custom.Strength) error {
	if master == nil {
		return errors.New("livefs: nil master key")
	}
	if !s.Valid() {
		return fmt.Errorf("livefs: invalid strength %v", s)
	}
	if err := os.Mkdir(cipherDir, 0o700); err != nil && !errors.Is(err, iofs.ErrExist) {
		return err
	}
	d, err := os.Open(cipherDir)
	if err != nil {
		return err
	}
	names, err := d.Readdirnames(1)
	d.Close()
	switch {
	case err == nil && len(names) > 0:
		return fmt.Errorf("%s is not empty", cipherDir)
	case err != nil && err != io.EOF:
		return err
	}
	return NewNames(master).CreateDirIV(cipherDir, []byte{byte(s), FormatVersion})
}

// MountOptions configures Mount.
type MountOptions struct {
	// AllowOther lets other users use the mount (FUSE allow_other); the
	// kernel then checks the usual owners and permissions.
	AllowOther bool
	// Log receives warnings, such as a damaged file being opened. May be nil.
	Log io.Writer
}

// realPath returns p as an absolute path with symlinks resolved.
func realPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// within reports whether path is dir or lies inside it.
func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// volCore is an encrypted folder opened with a key.
type volCore struct {
	cipherDir string // absolute, symlinks resolved
	master    [32]byte
	strength  custom.Strength
	names     *Names
	rootIV    [16]byte

	log    io.Writer // warnings; may be nil
	warned sync.Map  // plaintext paths already warned about
}

// openCore checks cipherDir's root dir IV with master and reads the strength
// and format stored in it.
func openCore(cipherDir string, master *[32]byte) (*volCore, error) {
	if master == nil {
		return nil, errors.New("livefs: nil master key")
	}
	abs, err := realPath(cipherDir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", cipherDir)
	}
	names := NewNames(master)
	// A wrong key derives a different dir IV file name, so it usually shows
	// up as a missing file rather than an authentication failure.
	iv, extra, err := names.ReadDirIV(abs)
	if errors.Is(err, iofs.ErrNotExist) || errors.Is(err, ErrWrongKey) {
		return nil, fmt.Errorf("%s: %w", cipherDir, ErrNotVolume)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cipherDir, err)
	}
	switch {
	case len(extra) == 1: // format v1 stored only the strength
		return nil, fmt.Errorf("%s was created by an older cryptr (format v1), which this version cannot open", cipherDir)
	case len(extra) != 2 || extra[1] != FormatVersion:
		return nil, fmt.Errorf("%s: unsupported folder format (created by a newer cryptr?)", cipherDir)
	case !custom.Strength(extra[0]).Valid():
		return nil, fmt.Errorf("%s: invalid strength in the root directory IV", cipherDir)
	}
	return &volCore{cipherDir: abs, master: *master, strength: custom.Strength(extra[0]), names: names, rootIV: iv}, nil
}

// warnDamaged logs, once per path and mount, that a damaged file was opened.
func (v *volCore) warnDamaged(path string) {
	if v.log == nil {
		return
	}
	if _, dup := v.warned.LoadOrStore(path, true); !dup {
		fmt.Fprintf(v.log, "warning: %s is damaged (its last write was torn, for example by a crash): its readable part is shown, changes are refused until \"cryptr repair\" fixes it\n", path)
	}
}
