//go:build cgofuse && unix

package livefs

import (
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/winfsp/cgofuse/fuse"
	"golang.org/x/sys/unix"
)

func openCipherFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}

func setMode(path string, mode uint32, isDir bool) error {
	return os.Chmod(path, os.FileMode(mode&0o777))
}

func fillOwner(st *fuse.Stat_t, fi os.FileInfo) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		st.Uid, st.Gid = s.Uid, s.Gid
	}
}

func diskSpace(dir string) (total, free, avail uint64, err error) {
	var s unix.Statfs_t
	if err := unix.Statfs(dir, &s); err != nil {
		return 0, 0, 0, err
	}
	bs := uint64(s.Bsize)
	return s.Blocks * bs, s.Bfree * bs, s.Bavail * bs, nil
}

func platformErrno(err error) int {
	var e syscall.Errno
	if errors.As(err, &e) {
		return int(e)
	}
	return 0
}

// mountTarget returns the absolute mountpoint, which must exist.
func mountTarget(mp string) (string, error) { return realPath(mp) }

func mountOptions(o MountOptions) []string {
	opts := []string{"fsname=cryptr", "subtype=cryptr"}
	if o.AllowOther {
		opts = append(opts, "allow_other", "default_permissions")
	}
	return []string{"-o", strings.Join(opts, ",")}
}
