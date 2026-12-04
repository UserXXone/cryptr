package livefs

// This file holds the open state of regular files. Every inode keeps at most
// one open cipher file and one Content (which caches the file's keys), shared
// by all handles; the last Release closes it.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

// errDamaged is returned for reads and writes of a cipher file whose size no
// valid cipher file can have (for example after a crash mid-write). Such a
// file can still be truncated to zero or removed.
var errDamaged = fmt.Errorf("livefs: damaged cipher file: %w", syscall.EIO)

// loadLocked makes sure n.file holds the cipher file, opened read-write when
// write is set, and n.content its Content (nil if the file is damaged). path
// is the cipher path, or "" to compute it. A file already open read-only is
// reopened read-write through /proc/self/fd, which works even after unlink.
// n.mu must be held.
func (n *node) loadLocked(path string, write bool) error {
	if n.file != nil && (n.writable || !write) {
		return nil
	}
	flag := syscall.O_NOFOLLOW
	if n.file != nil {
		path, flag = fmt.Sprintf("/proc/self/fd/%d", n.file.Fd()), 0
	} else if path == "" {
		p, err := n.vol.cipherPath(&n.Inode)
		if err != nil {
			return err
		}
		path = p
	}
	f, err := os.OpenFile(path, os.O_RDWR|flag, 0)
	writable := err == nil
	if err != nil && !write && (errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EROFS)) {
		f, err = os.OpenFile(path, os.O_RDONLY|flag, 0) // e.g. a 0444 file and we are not root
	}
	if err != nil {
		return err
	}
	c, err := OpenContent(f, &n.vol.master, n.vol.strength)
	if err != nil {
		c = nil // damaged: kept open so that it can be truncated
	}
	if n.file != nil {
		n.file.Close()
	}
	n.file, n.writable, n.content = f, writable, c
	return nil
}

// releaseLocked closes the cipher file once no handle uses it. n.mu must be
// held.
func (n *node) releaseLocked() {
	if n.opens == 0 && n.file != nil {
		n.file.Close()
		n.file, n.writable, n.content = nil, false, nil
	}
}

// truncateLocked sets the plaintext size. A damaged file can only be
// truncated to zero, which makes it a valid empty file again. n.file must be
// loaded read-write; n.mu must be held.
func (n *node) truncateLocked(size int64) error {
	if n.content != nil {
		return n.content.Truncate(size)
	}
	if size != 0 {
		return errDamaged
	}
	if err := n.file.Truncate(0); err != nil {
		return err
	}
	c, err := OpenContent(n.file, &n.vol.master, n.vol.strength)
	if err != nil {
		return err
	}
	n.content = c
	return nil
}

// openLocked opens a new handle on n; path is as for loadLocked. n.mu must
// be held.
func (n *node) openLocked(path string, flags uint32) (*handle, error) {
	write := flags&syscall.O_ACCMODE != syscall.O_RDONLY
	trunc := flags&syscall.O_TRUNC != 0
	if err := n.loadLocked(path, write || trunc); err != nil {
		return nil, err
	}
	if trunc {
		if err := n.truncateLocked(0); err != nil {
			n.releaseLocked()
			return nil, err
		}
	}
	// A damaged file opens only for writing, so that the kernel's truncate
	// after open(O_TRUNC) can repair it; reading it fails at once.
	if n.content == nil && !write {
		n.releaseLocked()
		return nil, errDamaged
	}
	n.opens++
	return &handle{n: n, append: flags&syscall.O_APPEND != 0}, nil
}

func (n *node) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	n.mu.Lock()
	defer n.mu.Unlock()
	h, err := n.openLocked("", flags)
	if err != nil {
		return nil, 0, errno(err)
	}
	return h, 0, 0
}

// handle is one open file description. All handles of an inode share the
// node's cipher file and Content.
type handle struct {
	n      *node
	append bool // O_APPEND: every write goes to the current end
}

var (
	_ fs.FileReader    = (*handle)(nil)
	_ fs.FileWriter    = (*handle)(nil)
	_ fs.FileFlusher   = (*handle)(nil)
	_ fs.FileReleaser  = (*handle)(nil)
	_ fs.FileAllocater = (*handle)(nil)
)

func (h *handle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if off < 0 {
		return nil, syscall.EINVAL
	}
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.content == nil {
		return nil, errno(errDamaged)
	}
	k, err := n.content.ReadAt(dest, off)
	if err != nil && err != io.EOF {
		return nil, errno(err)
	}
	return fuse.ReadResultData(dest[:k]), 0
}

func (h *handle) Write(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	if off < 0 {
		return 0, syscall.EINVAL
	}
	if off > maxPlainSize-int64(len(data)) && !h.append {
		return 0, syscall.EFBIG
	}
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.content == nil {
		return 0, errno(errDamaged)
	}
	if h.append {
		// The kernel's idea of the end may be stale; the cipher file's is not.
		size, err := n.content.Size()
		if err != nil {
			return 0, errno(err)
		}
		off = size
		if off > maxPlainSize-int64(len(data)) {
			return 0, syscall.EFBIG
		}
	}
	k, err := n.content.WriteAt(data, off)
	return uint32(k), errno(err)
}

// Allocate supports plain fallocate (mode 0): the file grows with zeros as
// if written. Hole punching and keep-size modes are not supported.
func (h *handle) Allocate(ctx context.Context, off, size uint64, mode uint32) syscall.Errno {
	if mode != 0 {
		return syscall.ENOTSUP
	}
	if off > uint64(maxPlainSize) || size > uint64(maxPlainSize)-off {
		return syscall.EFBIG
	}
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.content == nil {
		return errno(errDamaged)
	}
	cur, err := n.content.Size()
	if err != nil {
		return errno(err)
	}
	if end := int64(off + size); end > cur {
		return errno(n.content.Truncate(end))
	}
	return 0
}

// Flush has nothing to do: every write has already reached the cipher file.
func (h *handle) Flush(ctx context.Context) syscall.Errno { return 0 }

func (h *handle) Release(ctx context.Context) syscall.Errno {
	n := h.n
	n.mu.Lock()
	defer n.mu.Unlock()
	n.opens--
	n.releaseLocked()
	return 0
}
