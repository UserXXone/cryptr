package livefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// errInUse means another cryptr process holds the folder: a mount or a repair.
var errInUse = errors.New("is in use by another cryptr (mounted, or being repaired)")

// lockFolder takes an exclusive lock on a byte range far past the end of
// the folder's root dir IV file ivName (Windows cannot lock a directory),
// held until the returned file is closed. Reading the file is not affected.
func lockFolder(dir, ivName string) (*os.File, error) {
	f, err := os.Open(filepath.Join(dir, ivName))
	if err != nil {
		return nil, err
	}
	var ol windows.Overlapped
	ol.OffsetHigh = 0x7FFFFFFF
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
	if err != nil {
		f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errInUse
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return f, nil
}
