//go:build unix

package livefs

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// errInUse means another cryptr process holds the folder: a mount or a repair.
var errInUse = errors.New("is in use by another cryptr (mounted, or being repaired)")

// lockFolder takes a non-blocking exclusive flock on the cipher directory,
// held until the returned file is closed. It lives only in the kernel, so
// nothing is left on disk.
func lockFolder(dir string) (*os.File, error) {
	lock, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errInUse
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return lock, nil
}
