//go:build windows || cgofuse

package livefs

// This file is live mode's path-based file system, served through cgofuse:
// WinFsp on Windows (no cgo needed), libfuse on Linux when built with the
// cgofuse tag (used to test this code on Linux). It maps every plaintext
// path to its cipher path component by component, like the go-fuse file
// system in fs.go, and keeps one Content per open cipher file.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/winfsp/cgofuse/fuse"

	"github.com/UserXXone/cryptr/internal/cascade"
)

// Server is a mounted encrypted folder.
type Server struct {
	host *fuse.FileSystemHost
	done chan struct{}
	ok   bool // the mount succeeded (valid once done is closed)
}

// Mount checks that master opens the cipher directory and that it is not
// in use, then mounts its decrypted view on mountpoint (on Windows a free
// drive letter such as X:, or a directory that does not exist yet) and
// serves it until it is unmounted.
func Mount(cipherDir, mountpoint string, master *[32]byte, o MountOptions) (*Server, error) {
	v, err := openCore(cipherDir, master)
	if err != nil {
		return nil, err
	}
	v.log = o.Log
	mnt, err := mountTarget(mountpoint)
	if err != nil {
		return nil, err
	}
	if within(mnt, v.cipherDir) || within(v.cipherDir, mnt) {
		return nil, fmt.Errorf("mountpoint %s and encrypted folder %s must not contain each other", mountpoint, cipherDir)
	}
	lock, err := lockFolder(v.cipherDir, v.names.DirIVName())
	if errors.Is(err, errInUse) {
		return nil, fmt.Errorf("%s is already mounted, or in use by another cryptr", cipherDir)
	}
	if err != nil {
		return nil, err
	}
	pfs := &pathFS{
		v:       v,
		ready:   make(chan struct{}),
		ivs:     map[string][16]byte{v.cipherDir: v.rootIV},
		open:    map[string]*pfile{},
		handles: map[uint64]*phandle{},
	}
	host := fuse.NewFileSystemHost(pfs)
	host.SetCapReaddirPlus(true)
	srv := &Server{host: host, done: make(chan struct{})}
	go func() {
		srv.ok = host.Mount(mnt, mountOptions(o))
		lock.Close()
		close(srv.done)
	}()
	select {
	case <-pfs.ready:
		return srv, nil
	case <-srv.done:
		return nil, fmt.Errorf("cannot mount %s at %s (see the messages above)", cipherDir, mountpoint)
	}
}

// Unmount unmounts the file system.
func (s *Server) Unmount() error {
	if !s.host.Unmount() {
		return errors.New("unmount failed (are files still open there?)")
	}
	return nil
}

// Wait returns once the file system is unmounted, also from outside.
func (s *Server) Wait() { <-s.done }

// pathFS implements fuse.FileSystemInterface over a volCore.
type pathFS struct {
	fuse.FileSystemBase
	v     *volCore
	ready chan struct{}

	mu      sync.Mutex
	ivs     map[string][16]byte // dir IVs by cipher directory path
	open    map[string]*pfile   // open cipher files by path
	handles map[uint64]*phandle
	next    uint64
}

// pfile is an open cipher file, shared by all handles on it.
type pfile struct {
	cpath    string
	f        *os.File
	c        *Content
	writable bool
	opens    int
}

type phandle struct {
	pf     *pfile
	append bool
}

func (p *pathFS) Init() { close(p.ready) }

// dirIV returns the IV of the cipher directory cdir.
func (p *pathFS) dirIV(cdir string) ([16]byte, error) {
	p.mu.Lock()
	iv, ok := p.ivs[cdir]
	p.mu.Unlock()
	if ok {
		return iv, nil
	}
	iv, _, err := p.v.names.ReadDirIV(cdir)
	if err != nil {
		return iv, fmt.Errorf("%s: %w", cdir, err)
	}
	p.mu.Lock()
	p.ivs[cdir] = iv
	p.mu.Unlock()
	return iv, nil
}

// cipherPath maps the plaintext path ("/a/b") to its cipher path.
func (p *pathFS) cipherPath(path string) (string, error) {
	cur := p.v.cipherDir
	for _, part := range strings.Split(path, "/") {
		if part == "" {
			continue
		}
		iv, err := p.dirIV(cur)
		if err != nil {
			return "", err
		}
		enc, err := p.v.names.Encrypt(iv, part)
		if err != nil {
			return "", err
		}
		cur = filepath.Join(cur, enc)
	}
	return cur, nil
}

// forget drops cached IVs and moves open files from under old to new (new
// "" just drops them), after a rename or removal of old.
func (p *pathFS) forget(old, new string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	moved := func(k string) (string, bool) {
		if k != old && !strings.HasPrefix(k, old+string(filepath.Separator)) {
			return "", false
		}
		return new + k[len(old):], true
	}
	for k, iv := range p.ivs {
		if nk, ok := moved(k); ok {
			delete(p.ivs, k)
			if new != "" {
				p.ivs[nk] = iv
			}
		}
	}
	for k, pf := range p.open {
		if nk, ok := moved(k); ok {
			delete(p.open, k)
			if new != "" {
				pf.cpath = nk
				p.open[nk] = pf
			}
		}
	}
}

func (p *pathFS) fillStat(st *fuse.Stat_t, fi os.FileInfo) bool {
	*st = fuse.Stat_t{}
	switch {
	case fi.IsDir():
		st.Mode = fuse.S_IFDIR | uint32(fi.Mode().Perm())
		st.Nlink = 2
	case fi.Mode().IsRegular():
		st.Mode = fuse.S_IFREG | uint32(fi.Mode().Perm())
		st.Nlink = 1
		st.Size = shownSize(fi.Size())
	default:
		return false
	}
	t := fuse.NewTimespec(fi.ModTime())
	st.Mtim, st.Atim, st.Ctim, st.Birthtim = t, t, t, t
	st.Blksize = blockSize
	st.Blocks = (st.Size + 511) / 512
	fillOwner(st, fi)
	return true
}

func (p *pathFS) Getattr(path string, st *fuse.Stat_t, fh uint64) int {
	if h := p.handle(fh); h != nil {
		fi, err := h.pf.f.Stat()
		if err != nil {
			return errc(err)
		}
		p.fillStat(st, fi)
		return 0
	}
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	fi, err := os.Lstat(cpath)
	if err != nil {
		return errc(err)
	}
	if !p.fillStat(st, fi) {
		return -fuse.ENOENT
	}
	return 0
}

func (p *pathFS) Statfs(path string, st *fuse.Statfs_t) int {
	total, free, avail, err := diskSpace(p.v.cipherDir)
	if err != nil {
		return errc(err)
	}
	*st = fuse.Statfs_t{Bsize: blockSize, Frsize: blockSize, Blocks: total / blockSize,
		Bfree: free / blockSize, Bavail: avail / blockSize, Namemax: maxNameLen}
	return 0
}

func (p *pathFS) Opendir(path string) (int, uint64) {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err), ^uint64(0)
	}
	if fi, err := os.Stat(cpath); err != nil {
		return errc(err), ^uint64(0)
	} else if !fi.IsDir() {
		return -fuse.ENOTDIR, ^uint64(0)
	}
	return 0, 0
}

func (p *pathFS) Releasedir(path string, fh uint64) int { return 0 }

func (p *pathFS) Readdir(path string, fill func(name string, st *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	cdir, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	iv, err := p.dirIV(cdir)
	if err != nil {
		return errc(err)
	}
	entries, err := os.ReadDir(cdir)
	if err != nil {
		return errc(err)
	}
	fill(".", nil, 0)
	fill("..", nil, 0)
	ivName := p.v.names.DirIVName()
	for _, e := range entries {
		if e.Name() == ivName {
			continue
		}
		name, err := p.v.names.Decrypt(iv, e.Name())
		if err != nil {
			continue // not written by this volume: hidden
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		var st fuse.Stat_t
		if !p.fillStat(&st, fi) {
			continue
		}
		if !fill(name, &st, 0) {
			break
		}
	}
	return 0
}

func (p *pathFS) Mkdir(path string, mode uint32) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	if err := os.Mkdir(cpath, 0o700); err != nil {
		return errc(err)
	}
	iv, err := p.v.names.createDirIV(cpath, nil)
	if err != nil {
		os.Remove(cpath)
		return errc(err)
	}
	setMode(cpath, mode, true)
	p.mu.Lock()
	p.ivs[cpath] = iv
	p.mu.Unlock()
	return 0
}

func (p *pathFS) Unlink(path string) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	if fi, err := os.Lstat(cpath); err != nil {
		return errc(err)
	} else if fi.IsDir() {
		return -fuse.EISDIR
	}
	if err := os.Remove(cpath); err != nil {
		return errc(err)
	}
	// An open file stays usable through its handles, but is no longer
	// found by path: a new file of the same name gets its own entry.
	p.forget(cpath, "")
	return 0
}

// removeDir removes the empty cipher directory cdir and its dir IV file,
// putting the IV file back if the directory cannot be removed.
func (p *pathFS) removeDir(cdir string) error {
	ivPath := filepath.Join(cdir, p.v.names.DirIVName())
	entries, err := os.ReadDir(cdir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != p.v.names.DirIVName() {
			return errNotEmpty
		}
	}
	data, err := os.ReadFile(ivPath)
	if err != nil {
		return err
	}
	p.forget(cdir, "")
	if err := os.Remove(ivPath); err != nil {
		return err
	}
	if err := os.Remove(cdir); err != nil {
		os.WriteFile(ivPath, data, 0o600)
		return err
	}
	return nil
}

func (p *pathFS) Rmdir(path string) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	return errc(p.removeDir(cpath))
}

func (p *pathFS) Rename(oldpath, newpath string) int {
	cold, err := p.cipherPath(oldpath)
	if err != nil {
		return errc(err)
	}
	cnew, err := p.cipherPath(newpath)
	if err != nil {
		return errc(err)
	}
	src, err := os.Lstat(cold)
	if err != nil {
		return errc(err)
	}
	if dst, err := os.Lstat(cnew); err == nil {
		switch {
		case os.SameFile(src, dst):
			return 0
		case src.IsDir() && !dst.IsDir():
			return -fuse.ENOTDIR
		case !src.IsDir() && dst.IsDir():
			return -fuse.EISDIR
		case dst.IsDir():
			if err := p.removeDir(cnew); err != nil {
				return errc(err)
			}
		default:
			p.forget(cnew, "") // the replaced file is unlinked
		}
	}
	if err := os.Rename(cold, cnew); err != nil {
		return errc(err)
	}
	p.forget(cold, cnew)
	return 0
}

func (p *pathFS) Chmod(path string, mode uint32) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	fi, err := os.Lstat(cpath)
	if err != nil {
		return errc(err)
	}
	return errc(setMode(cpath, mode, fi.IsDir()))
}

// Chown is accepted and ignored: owners belong to the cipher files.
func (p *pathFS) Chown(path string, uid, gid uint32) int { return 0 }

func (p *pathFS) Utimens(path string, tmsp []fuse.Timespec) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	now := time.Now()
	atime, mtime := now, now
	if len(tmsp) == 2 {
		atime, mtime = tmsp[0].Time(), tmsp[1].Time()
	}
	return errc(os.Chtimes(cpath, atime, mtime))
}

func (p *pathFS) Access(path string, mask uint32) int {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	_, err = os.Lstat(cpath)
	return errc(err)
}

func (p *pathFS) handle(fh uint64) *phandle {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.handles[fh]
}

// openFile opens the cipher file cpath (creating it with create) and
// returns a new handle on it. p.mu must not be held.
func (p *pathFS) openFile(path, cpath string, flags int, create bool, mode uint32) (int, uint64) {
	write := flags&fuse.O_ACCMODE != fuse.O_RDONLY || flags&fuse.O_TRUNC != 0
	p.mu.Lock()
	defer p.mu.Unlock()
	pf := p.open[cpath]
	if create && pf != nil && flags&fuse.O_EXCL != 0 {
		return -fuse.EEXIST, ^uint64(0)
	}
	if pf == nil || (write && !pf.writable) {
		osFlags := 0
		if create {
			osFlags |= os.O_CREATE
			if flags&fuse.O_EXCL != 0 {
				osFlags |= os.O_EXCL
			}
		}
		f, err := openCipherFile(cpath, os.O_RDWR|osFlags, os.FileMode(mode&0o777))
		writable := err == nil
		if err != nil && !write && errors.Is(err, os.ErrPermission) {
			f, err = openCipherFile(cpath, os.O_RDONLY, 0)
		}
		if err != nil {
			return errc(err), ^uint64(0)
		}
		c, err := OpenContent(f, &p.v.master, p.v.strength)
		if err != nil {
			f.Close()
			return errc(err), ^uint64(0)
		}
		if pf == nil {
			pf = &pfile{cpath: cpath}
			p.open[cpath] = pf
		} else {
			pf.f.Close()
		}
		pf.f, pf.c, pf.writable = f, c, writable
	}
	if flags&fuse.O_TRUNC != 0 {
		if err := pf.c.Truncate(0); err != nil {
			p.releaseLocked(pf)
			return errc(err), ^uint64(0)
		}
	}
	if d, _ := pf.c.Damaged(); d {
		p.v.warnDamaged(path)
	}
	pf.opens++
	p.next++
	p.handles[p.next] = &phandle{pf: pf, append: flags&fuse.O_APPEND != 0}
	return 0, p.next
}

// releaseLocked closes pf once no handle uses it. p.mu must be held.
func (p *pathFS) releaseLocked(pf *pfile) {
	if pf.opens > 0 {
		return
	}
	pf.f.Close()
	if p.open[pf.cpath] == pf {
		delete(p.open, pf.cpath)
	}
}

func (p *pathFS) Create(path string, flags int, mode uint32) (int, uint64) {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err), ^uint64(0)
	}
	return p.openFile(path, cpath, flags, true, mode)
}

func (p *pathFS) Open(path string, flags int) (int, uint64) {
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err), ^uint64(0)
	}
	if fi, err := os.Lstat(cpath); err != nil {
		return errc(err), ^uint64(0)
	} else if !fi.Mode().IsRegular() {
		return -fuse.EISDIR, ^uint64(0)
	}
	return p.openFile(path, cpath, flags, false, 0)
}

func (p *pathFS) Truncate(path string, size int64, fh uint64) int {
	if h := p.handle(fh); h != nil {
		return errc(h.pf.c.Truncate(size))
	}
	cpath, err := p.cipherPath(path)
	if err != nil {
		return errc(err)
	}
	e, tfh := p.openFile(path, cpath, fuse.O_RDWR, false, 0)
	if e != 0 {
		return e
	}
	defer p.Release(path, tfh)
	return errc(p.handle(tfh).pf.c.Truncate(size))
}

func (p *pathFS) Read(path string, buff []byte, ofst int64, fh uint64) int {
	h := p.handle(fh)
	if h == nil {
		return -fuse.EBADF
	}
	n, err := h.pf.c.ReadAt(buff, ofst)
	if err != nil && err != io.EOF {
		return errc(err)
	}
	return n
}

func (p *pathFS) Write(path string, buff []byte, ofst int64, fh uint64) int {
	h := p.handle(fh)
	if h == nil {
		return -fuse.EBADF
	}
	if h.append {
		size, err := h.pf.c.Size()
		if err != nil {
			return errc(err)
		}
		ofst = size
	}
	n, err := h.pf.c.WriteAt(buff, ofst)
	if err != nil && n == 0 {
		return errc(err)
	}
	return n
}

func (p *pathFS) Flush(path string, fh uint64) int { return 0 }

func (p *pathFS) Fsync(path string, datasync bool, fh uint64) int {
	h := p.handle(fh)
	if h == nil {
		return -fuse.EBADF
	}
	return errc(h.pf.f.Sync())
}

func (p *pathFS) Release(path string, fh uint64) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.handles[fh]
	if h == nil {
		return -fuse.EBADF
	}
	delete(p.handles, fh)
	h.pf.opens--
	p.releaseLocked(h.pf)
	return 0
}

// errNotEmpty is returned for removing a directory that is not empty.
var errNotEmpty = errors.New("directory not empty")

// errc maps an error to a negative FUSE error number.
func errc(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errNotEmpty):
		return -fuse.ENOTEMPTY
	case errors.Is(err, os.ErrNotExist):
		return -fuse.ENOENT
	case errors.Is(err, os.ErrExist):
		return -fuse.EEXIST
	case errors.Is(err, os.ErrPermission):
		return -fuse.EACCES
	case errors.Is(err, ErrDamaged), errors.Is(err, cascade.ErrAuth):
		return -fuse.EIO
	case errors.Is(err, syscall.ENAMETOOLONG):
		return -fuse.ENAMETOOLONG
	case errors.Is(err, syscall.EINVAL):
		return -fuse.EINVAL
	}
	if e := platformErrno(err); e != 0 {
		return -e
	}
	return -fuse.EIO
}
