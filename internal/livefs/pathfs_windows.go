package livefs

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/winfsp/cgofuse/fuse"
	"golang.org/x/sys/windows"
)

// openCipherFile opens a cipher file the way os.OpenFile does, but shares
// it for deleting too: Windows then lets the file be removed or renamed
// while it is open, as the file system must allow.
func openCipherFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	access := uint32(windows.GENERIC_READ)
	if flag&(os.O_WRONLY|os.O_RDWR) != 0 {
		access |= windows.GENERIC_WRITE
	}
	disp := uint32(windows.OPEN_EXISTING)
	switch {
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		disp = windows.CREATE_NEW
	case flag&os.O_CREATE != 0:
		disp = windows.OPEN_ALWAYS
	}
	attrs := uint32(windows.FILE_ATTRIBUTE_NORMAL)
	if flag&os.O_CREATE != 0 && perm&0o200 == 0 {
		attrs = windows.FILE_ATTRIBUTE_READONLY
	}
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	h, err := windows.CreateFile(p, access, share, nil, disp, attrs, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// longPath adds the \\?\ prefix to long absolute paths, which plain Win32
// calls need beyond 260 characters (the os package does this itself).
func longPath(p string) string {
	if len(p) < 248 || strings.HasPrefix(p, `\\`) || !filepath.IsAbs(p) {
		return p
	}
	return `\\?\` + filepath.Clean(p)
}

// setMode makes a file read-only or writable; Windows has no other modes.
func setMode(path string, mode uint32, isDir bool) error {
	if isDir {
		return nil
	}
	return os.Chmod(path, os.FileMode(mode&0o777))
}

// fillOwner reports every file as the caller's: Windows permissions do not
// map to owners and modes.
func fillOwner(st *fuse.Stat_t, fi os.FileInfo) {
	uid, gid, _ := fuse.Getcontext()
	st.Uid, st.Gid = uid, gid
}

func diskSpace(dir string) (total, free, avail uint64, err error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0, 0, err
	}
	err = windows.GetDiskFreeSpaceEx(p, &avail, &total, &free)
	return total, free, avail, err
}

func platformErrno(err error) int {
	var e syscall.Errno
	if !errors.As(err, &e) {
		return 0
	}
	switch e {
	case windows.ERROR_DIR_NOT_EMPTY:
		return fuse.ENOTEMPTY
	case windows.ERROR_DISK_FULL, windows.ERROR_HANDLE_DISK_FULL:
		return fuse.ENOSPC
	case windows.ERROR_FILENAME_EXCED_RANGE:
		return fuse.ENAMETOOLONG
	case windows.ERROR_INVALID_NAME:
		return fuse.EINVAL
	case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION:
		return fuse.EBUSY
	case windows.ERROR_NOT_SAME_DEVICE:
		return fuse.EXDEV
	}
	return 0
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:$`)

// mountTarget accepts a free drive letter (X:) or a directory that does not
// exist yet, which WinFsp creates.
func mountTarget(mp string) (string, error) {
	if driveLetter.MatchString(mp) {
		return strings.ToUpper(mp), nil
	}
	abs, err := filepath.Abs(mp)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(abs); err == nil {
		return "", errors.New("on Windows the mountpoint must be a free drive letter (such as X:) or a folder that does not exist yet")
	}
	return abs, nil
}

func mountOptions(o MountOptions) []string {
	return []string{"-o", "uid=-1,gid=-1", "-o", "FileSystemName=cryptr", "-o", "volname=cryptr"}
}
