package livefs

// This file is the FUSE file system of live mode. Every plaintext path maps
// to a cipher path: each component is encrypted with the dir IV of the
// directory holding it (names.go), and regular files hold block-encrypted
// content (content.go). Nothing but encrypted names, dir IV files and
// encrypted blocks is ever written to the cipher directory.

import (
	"context"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"

	"github.com/UserXXone/cryptr/internal/custom"
)

// ErrNotVolume means a directory has no root dir IV this key can open: the
// key is wrong, or the directory was never set up with Init.
var ErrNotVolume = errors.New("wrong key or not a cryptr folder")

// attrTimeout is how long the kernel may cache attributes and entries.
const attrTimeout = time.Second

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

// Mount checks that master opens the cipher directory and that it is not
// mounted already, then mounts its decrypted view on mountpoint and starts
// serving it. Call Unmount on the returned server to unmount; Wait returns
// once the file system is unmounted, also when that happens from outside
// (fusermount -u).
func Mount(cipherDir, mountpoint string, master *[32]byte, o MountOptions) (*Server, error) {
	v, err := openVolume(cipherDir, master)
	if err != nil {
		return nil, err
	}
	v.log = o.Log
	mnt, err := realPath(mountpoint)
	if err != nil {
		return nil, err
	}
	// Serving a cipher directory from inside its own mount (or the other
	// way round) would make the file system call itself.
	if within(mnt, v.cipherDir) || within(v.cipherDir, mnt) {
		return nil, fmt.Errorf("mountpoint %s and encrypted folder %s must not contain each other", mountpoint, cipherDir)
	}
	// Two mounts of one folder would each cache their own view of it. An
	// exclusive flock on the folder, held while mounted, refuses a second
	// mount; it lives only in the kernel, so nothing is left on disk.
	lock, err := lockFolder(v.cipherDir)
	if errors.Is(err, errInUse) {
		return nil, fmt.Errorf("%s is already mounted, or in use by another cryptr", cipherDir)
	}
	if err != nil {
		return nil, err
	}
	sec := attrTimeout
	opts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther: o.AllowOther,
			Name:       "cryptr",
			FsName:     v.cipherDir,
			// Bigger writes are cheaper: an append re-seals the previous
			// last block once per write call. Capped by the kernel limit.
			MaxWrite: fuse.MAX_KERNEL_WRITE,
			// The kernel then answers every xattr call with ENOTSUP itself.
			DisableXAttrs: true,
		},
		EntryTimeout: &sec,
		// No global AttrTimeout: every reply sets attrTimeout itself, so a
		// damaged file's entry can carry no cached attributes at all.
		NullPermissions: true,
		RootStableAttr:  &fs.StableAttr{Ino: v.rootIno},
	}
	if o.AllowOther {
		// Other users can reach the mount: the kernel must check the
		// owners and modes it reports. (Without allow_other only the
		// mounting user can, and the cipher files' own permissions apply.)
		// The price: the kernel's permission checks fetch attributes, so a
		// damaged file can then only be removed, not emptied in place.
		opts.Options = append(opts.Options, "default_permissions")
	}
	fsrv, err := fs.Mount(mnt, &node{vol: v}, opts)
	if err != nil {
		lock.Close()
		return nil, err
	}
	srv := &Server{Server: fsrv, lock: lock}
	go srv.Wait() // release the lock even if the caller never waits
	return srv, nil
}

// Server is a mounted volume. Its Wait also releases the folder's mount
// lock, so that the folder can be mounted again once Wait has returned.
type Server struct {
	*fuse.Server
	lock *os.File
	once sync.Once
}

// Wait returns once the volume is unmounted, also from outside (fusermount
// -u), and releases the mount lock.
func (s *Server) Wait() {
	s.Server.Wait()
	s.once.Do(func() { s.lock.Close() })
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

// volume is the state shared by every node of one mounted cipher directory.
type volume struct {
	cipherDir string // absolute, symlinks resolved
	master    [32]byte
	strength  custom.Strength
	names     *Names
	rootDev   uint64
	rootIno   uint64

	mu  sync.Mutex
	ivs map[uint64][16]byte // dir IVs by inode number of the cipher directory

	log    io.Writer // warnings; may be nil
	warned sync.Map  // plaintext paths already warned about
}

// warnDamaged logs, once per path and mount, that a damaged file was opened.
func (v *volume) warnDamaged(path string) {
	if v.log == nil {
		return
	}
	if _, dup := v.warned.LoadOrStore(path, true); !dup {
		fmt.Fprintf(v.log, "warning: %s is damaged (its last write was torn, for example by a crash): its readable part is shown, changes are refused until \"cryptr repair\" fixes it\n", path)
	}
}

// openVolume checks cipherDir's root dir IV with master and reads the
// strength stored in it.
func openVolume(cipherDir string, master *[32]byte) (*volume, error) {
	if master == nil {
		return nil, errors.New("livefs: nil master key")
	}
	abs, err := realPath(cipherDir)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Stat(abs, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: cipherDir, Err: err}
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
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
	v := &volume{
		cipherDir: abs,
		master:    *master,
		strength:  custom.Strength(extra[0]),
		names:     names,
		rootDev:   uint64(st.Dev),
		ivs:       map[uint64][16]byte{},
	}
	v.rootIno = v.ino(&st)
	v.ivs[v.rootIno] = iv
	return v, nil
}

// ino is the inode number the mount reports for a cipher file: the backing
// inode number, with the device mixed in for files on other devices.
func (v *volume) ino(st *syscall.Stat_t) uint64 {
	swap := func(x uint64) uint64 { return x<<32 | x>>32 }
	return swap(uint64(st.Dev)) ^ swap(v.rootDev) ^ st.Ino
}

func (v *volume) stableAttr(st *syscall.Stat_t) fs.StableAttr {
	return fs.StableAttr{Mode: st.Mode & syscall.S_IFMT, Ino: v.ino(st)}
}

// dirIV returns the dir IV of directory dir, whose cipher path is cpath. IVs
// are cached by inode number, which survives renames.
func (v *volume) dirIV(dir *fs.Inode, cpath string) ([16]byte, error) {
	ino := dir.StableAttr().Ino
	v.mu.Lock()
	iv, ok := v.ivs[ino]
	v.mu.Unlock()
	if ok {
		return iv, nil
	}
	iv, _, err := v.names.ReadDirIV(cpath)
	if err != nil {
		if _, serr := os.Lstat(cpath); serr != nil {
			return iv, serr // the directory itself is gone
		}
		return iv, fmt.Errorf("livefs: %s: %v: %w", cpath, err, syscall.EIO)
	}
	v.mu.Lock()
	v.ivs[ino] = iv
	v.mu.Unlock()
	return iv, nil
}

// forgetIV drops a removed directory's IV: its inode number may be reused.
func (v *volume) forgetIV(ino uint64) {
	v.mu.Lock()
	delete(v.ivs, ino)
	v.mu.Unlock()
}

// cipherPath returns the current cipher path of in, encrypting each name on
// the way down from the root with its parent's dir IV. It is computed from
// the inode tree each time, so it follows renames. A node that is no longer
// linked into the tree (deleted) yields ENOENT.
func (v *volume) cipherPath(in *fs.Inode) (string, error) {
	type step struct {
		name string
		dir  *fs.Inode
	}
	var steps []step
	for cur := in; !cur.IsRoot(); {
		name, parent := cur.Parent()
		if parent == nil {
			return "", syscall.ENOENT
		}
		steps = append(steps, step{name, parent})
		cur = parent
	}
	p := v.cipherDir
	for i := len(steps) - 1; i >= 0; i-- {
		iv, err := v.dirIV(steps[i].dir, p)
		if err != nil {
			return "", err
		}
		enc, err := v.names.Encrypt(iv, steps[i].name)
		if err != nil {
			return "", err
		}
		p = filepath.Join(p, enc)
	}
	return p, nil
}

// removeDirIV deletes the dir IV file of cipher directory p if it is the
// only entry left (ENOTEMPTY otherwise), so that p can be removed or
// replaced. restore puts the file back if that then fails.
func (v *volume) removeDirIV(p string) (restore func(), err error) {
	d, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	entries, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return nil, err
	}
	ivName := v.names.DirIVName()
	for _, e := range entries {
		if e != ivName {
			return nil, syscall.ENOTEMPTY
		}
	}
	ivPath := filepath.Join(p, ivName)
	data, err := os.ReadFile(ivPath)
	if errors.Is(err, iofs.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := os.Remove(ivPath); err != nil {
		return nil, err
	}
	return func() {
		f, err := os.OpenFile(ivPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return
		}
		f.Write(data)
		f.Sync()
		f.Close()
	}, nil
}

// errno turns err into the errno a FUSE reply carries: the system error
// inside err if there is one, else EIO (failed authentication, invalid
// cipher files and other data errors).
func errno(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	var e syscall.Errno
	if errors.As(err, &e) {
		return fs.ToErrno(e)
	}
	return syscall.EIO
}

// setAttr fills out from a cipher file's stat, reporting regular files at
// their plaintext size (see shownSize for damaged files).
func setAttr(out *fuse.Attr, st *syscall.Stat_t) syscall.Errno {
	out.FromStat(st)
	if st.Mode&syscall.S_IFMT == syscall.S_IFREG {
		out.Size = uint64(shownSize(st.Size))
	}
	return 0
}

// chownCaller gives a new file or directory to the calling user when the
// file system runs as root, as a normal file system would.
func chownCaller(ctx context.Context, path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	c, ok := fuse.FromContext(ctx)
	if !ok {
		return nil
	}
	return os.Lchown(path, int(c.Uid), int(c.Gid))
}

// node is a directory or regular file of the mounted volume. All nodes share
// one type so that every child of a directory is a *node.
type node struct {
	fs.Inode
	vol *volume

	// The open state of a regular file, shared by all its handles: at most
	// one cipher file and one Content per inode. mu guards these fields and
	// serialises every operation on the file's content.
	mu       sync.Mutex
	file     *os.File // the cipher file, nil while no handle is open
	writable bool     // file was opened read-write
	content  *Content // nil while file is not a valid cipher file
	opens    int      // open handles
}

var (
	_ fs.NodeLookuper  = (*node)(nil)
	_ fs.NodeGetattrer = (*node)(nil)
	_ fs.NodeSetattrer = (*node)(nil)
	_ fs.NodeReaddirer = (*node)(nil)
	_ fs.NodeCreater   = (*node)(nil)
	_ fs.NodeOpener    = (*node)(nil)
	_ fs.NodeMkdirer   = (*node)(nil)
	_ fs.NodeRmdirer   = (*node)(nil)
	_ fs.NodeUnlinker  = (*node)(nil)
	_ fs.NodeRenamer   = (*node)(nil)
	_ fs.NodeFsyncer   = (*node)(nil)
	_ fs.NodeStatfser  = (*node)(nil)
	_ fs.NodeSymlinker = (*node)(nil)
	_ fs.NodeLinker    = (*node)(nil)
	_ fs.NodeMknoder   = (*node)(nil)
)

// childPath returns the cipher path of name inside directory n.
func (n *node) childPath(name string) (string, error) {
	dir, err := n.vol.cipherPath(&n.Inode)
	if err != nil {
		return "", err
	}
	iv, err := n.vol.dirIV(&n.Inode, dir)
	if err != nil {
		return "", err
	}
	enc, err := n.vol.names.Encrypt(iv, name)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, enc), nil
}

func dirOrRegular(mode uint32) bool {
	t := mode & syscall.S_IFMT
	return t == syscall.S_IFDIR || t == syscall.S_IFREG
}

func (n *node) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	p, err := n.childPath(name)
	if err != nil {
		return nil, errno(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return nil, fs.ToErrno(err)
	}
	if !dirOrRegular(st.Mode) {
		return nil, syscall.ENOENT
	}
	if setAttr(&out.Attr, &st) == 0 {
		out.SetAttrTimeout(attrTimeout)
	} else {
		// A damaged file is still found, so that it can be removed or
		// emptied, but with no cacheable attributes: stat gets EIO.
		out.Size = 0
	}
	return n.NewInode(ctx, &node{vol: n.vol}, n.vol.stableAttr(&st)), 0
}

// stat stats the open cipher file if there is one, else the cipher path.
func (n *node) stat() (*syscall.Stat_t, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.file != nil {
		fi, err := n.file.Stat()
		if err != nil {
			return nil, err
		}
		return fi.Sys().(*syscall.Stat_t), nil
	}
	p, err := n.vol.cipherPath(&n.Inode)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (n *node) Getattr(ctx context.Context, f fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	st, err := n.stat()
	if err != nil {
		return errno(err)
	}
	if e := setAttr(&out.Attr, st); e != 0 {
		return e
	}
	out.SetTimeout(attrTimeout)
	return 0
}

// setMeta applies mode, owner and times from in to the cipher file f, or to
// path when f is nil.
func setMeta(in *fuse.SetAttrIn, f *os.File, path string) error {
	if m, ok := in.GetMode(); ok {
		var err error
		if f != nil {
			err = syscall.Fchmod(int(f.Fd()), m)
		} else {
			err = syscall.Chmod(path, m)
		}
		if err != nil {
			return err
		}
	}
	uid, uok := in.GetUID()
	gid, gok := in.GetGID()
	if uok || gok {
		u, g := -1, -1
		if uok {
			u = int(uid)
		}
		if gok {
			g = int(gid)
		}
		var err error
		if f != nil {
			err = f.Chown(u, g)
		} else {
			err = os.Lchown(path, u, g)
		}
		if err != nil {
			return err
		}
	}
	return setTimes(in, f, path)
}

// setTimes applies atime and mtime from in. An open file is reached through
// /proc/self/fd, which also works once it has been unlinked.
func setTimes(in *fuse.SetAttrIn, f *os.File, path string) error {
	mtime, mok := in.GetMTime()
	atime, aok := in.GetATime()
	if !mok && !aok {
		return nil
	}
	ts := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, {Nsec: unix.UTIME_OMIT}}
	var err error
	if aok {
		if ts[0], err = unix.TimeToTimespec(atime); err != nil {
			return err
		}
	}
	if mok {
		if ts[1], err = unix.TimeToTimespec(mtime); err != nil {
			return err
		}
	}
	if f != nil {
		return unix.UtimesNanoAt(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), ts, 0)
	}
	return unix.UtimesNanoAt(unix.AT_FDCWD, path, ts, unix.AT_SYMLINK_NOFOLLOW)
}

func (n *node) Setattr(ctx context.Context, f fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	if n.IsDir() {
		if _, ok := in.GetSize(); ok {
			return syscall.EISDIR
		}
		p, err := n.vol.cipherPath(&n.Inode)
		if err == nil {
			err = setMeta(in, nil, p)
		}
		if err != nil {
			return errno(err)
		}
		return n.Getattr(ctx, f, out)
	}
	if e := n.setattrFile(in); e != 0 {
		return e
	}
	return n.Getattr(ctx, f, out)
}

func (n *node) setattrFile(in *fuse.SetAttrIn) syscall.Errno {
	n.mu.Lock()
	defer n.mu.Unlock()
	var path string
	if n.file == nil {
		p, err := n.vol.cipherPath(&n.Inode)
		if err != nil {
			return errno(err)
		}
		path = p
	}
	// Mode and owner, then size, then times, so that an explicit mtime is
	// not overwritten by the truncate.
	meta := *in
	meta.Valid &^= fuse.FATTR_ATIME | fuse.FATTR_MTIME | fuse.FATTR_ATIME_NOW | fuse.FATTR_MTIME_NOW
	if err := setMeta(&meta, n.file, path); err != nil {
		return errno(err)
	}
	if size, ok := in.GetSize(); ok {
		if size > uint64(maxPlainSize) {
			return syscall.EFBIG
		}
		// Without an open handle, the cipher file is opened just for this.
		err := n.loadLocked(path, true)
		if err == nil {
			err = n.truncateLocked(int64(size))
		}
		n.releaseLocked()
		if err != nil {
			return errno(err)
		}
	}
	return errno(setTimes(in, n.file, path))
}

func (n *node) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	dir, err := n.vol.cipherPath(&n.Inode)
	if err != nil {
		return nil, errno(err)
	}
	iv, err := n.vol.dirIV(&n.Inode, dir)
	if err != nil {
		return nil, errno(err)
	}
	ds, e := fs.NewLoopbackDirStream(dir)
	if e != 0 {
		return nil, e
	}
	defer ds.Close()
	ivName := n.vol.names.DirIVName()
	var list []fuse.DirEntry
	for ds.HasNext() {
		de, e := ds.Next()
		if e != 0 {
			return nil, e
		}
		switch de.Name {
		case ".", "..":
			list = append(list, de)
			continue
		case ivName:
			continue
		}
		mode := de.Mode & syscall.S_IFMT
		if mode == 0 { // the file system did not say; ask
			var st syscall.Stat_t
			if syscall.Lstat(filepath.Join(dir, de.Name), &st) != nil {
				continue
			}
			mode = st.Mode & syscall.S_IFMT
		}
		if !dirOrRegular(mode) {
			continue
		}
		name, err := n.vol.names.Decrypt(iv, de.Name)
		if err != nil {
			continue // not a name this volume wrote
		}
		list = append(list, fuse.DirEntry{Name: name, Mode: mode, Ino: de.Ino})
	}
	return fs.NewListDirStream(list), 0
}

func (n *node) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	p, err := n.childPath(name)
	if err != nil {
		return nil, nil, 0, errno(err)
	}
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if errors.Is(err, iofs.ErrExist) && flags&syscall.O_EXCL == 0 {
		return n.createExisting(ctx, name, p, flags, out)
	}
	if err != nil {
		return nil, nil, 0, errno(err)
	}
	child, st, err := n.vol.newFile(ctx, f, mode)
	if err != nil {
		f.Close()
		os.Remove(p)
		return nil, nil, 0, errno(err)
	}
	setAttr(&out.Attr, st)
	out.SetAttrTimeout(attrTimeout)
	in := n.NewInode(ctx, child, n.vol.stableAttr(st))
	return in, &handle{n: child, append: flags&syscall.O_APPEND != 0}, 0, 0
}

// newFile sets up a freshly created, empty cipher file f and returns its
// node, holding f open for the caller's handle.
func (v *volume) newFile(ctx context.Context, f *os.File, mode uint32) (*node, *syscall.Stat_t, error) {
	if err := syscall.Fchmod(int(f.Fd()), mode&07777); err != nil {
		return nil, nil, err
	}
	if err := chownCaller(ctx, f.Name()); err != nil {
		return nil, nil, err
	}
	c, err := OpenContent(f, &v.master, v.strength)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	return &node{vol: v, file: f, writable: true, content: c, opens: 1}, fi.Sys().(*syscall.Stat_t), nil
}

// createExisting handles a CREATE without O_EXCL for a name that exists on
// disk although the kernel thought it did not: it opens the existing file,
// reusing its node if the tree has one, so the file keeps a single Content.
func (n *node) createExisting(ctx context.Context, name, p string, flags uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return nil, nil, 0, fs.ToErrno(err)
	}
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFREG:
	case syscall.S_IFDIR:
		return nil, nil, 0, syscall.EISDIR
	default:
		return nil, nil, 0, syscall.EEXIST
	}
	var child *node
	if in := n.GetChild(name); in != nil && in.StableAttr().Ino == n.vol.ino(&st) {
		child = in.Operations().(*node)
	} else {
		child = &node{vol: n.vol}
		n.NewInode(ctx, child, n.vol.stableAttr(&st))
	}
	child.mu.Lock()
	h, err := child.openLocked(p, flags)
	child.mu.Unlock()
	if err != nil {
		return nil, nil, 0, errno(err)
	}
	if e := setAttr(&out.Attr, &st); e == 0 {
		out.SetAttrTimeout(attrTimeout)
	}
	return child.EmbeddedInode(), h, 0, 0
}

// mkdirHook, if set, runs in Mkdir right after the cipher directory p was
// created. Only tests set it.
var mkdirHook func(v *volume, p string)

func (n *node) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	p, err := n.childPath(name)
	if err != nil {
		return nil, errno(err)
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return nil, errno(err)
	}
	if mkdirHook != nil {
		mkdirHook(n.vol, p)
	}
	fail := func(err error) (*fs.Inode, syscall.Errno) {
		os.Remove(filepath.Join(p, n.vol.names.DirIVName()))
		syscall.Rmdir(p)
		return nil, errno(err)
	}
	// The dir IV goes in before the final mode, which may forbid writing.
	iv, err := n.vol.names.createDirIV(p, nil)
	if err != nil {
		return fail(err)
	}
	if err := syscall.Chmod(p, mode&07777); err != nil {
		return fail(err)
	}
	if err := chownCaller(ctx, p); err != nil {
		return fail(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return fail(err)
	}
	// Cache the new IV under the new inode number, replacing whatever an
	// earlier directory with that number may have left.
	n.vol.mu.Lock()
	n.vol.ivs[n.vol.ino(&st)] = iv
	n.vol.mu.Unlock()
	setAttr(&out.Attr, &st)
	out.SetAttrTimeout(attrTimeout)
	return n.NewInode(ctx, &node{vol: n.vol}, n.vol.stableAttr(&st)), 0
}

func (n *node) Rmdir(ctx context.Context, name string) syscall.Errno {
	p, err := n.childPath(name)
	if err != nil {
		return errno(err)
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		return fs.ToErrno(err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		return syscall.ENOTDIR
	}
	restore, err := n.vol.removeDirIV(p)
	if err != nil {
		return errno(err)
	}
	// Forget the IV before the inode number can be reused by a new
	// directory; with the IV file gone it cannot be cached again.
	n.vol.forgetIV(n.vol.ino(&st))
	if err := syscall.Rmdir(p); err != nil {
		restore()
		return fs.ToErrno(err)
	}
	return 0
}

func (n *node) Unlink(ctx context.Context, name string) syscall.Errno {
	p, err := n.childPath(name)
	if err != nil {
		return errno(err)
	}
	return fs.ToErrno(syscall.Unlink(p))
}

func (n *node) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	if flags&^unix.RENAME_NOREPLACE != 0 {
		return syscall.ENOTSUP // RENAME_EXCHANGE, RENAME_WHITEOUT
	}
	np, ok := newParent.(*node)
	if !ok {
		return syscall.EXDEV
	}
	src, err := n.childPath(name)
	if err != nil {
		return errno(err)
	}
	dst, err := np.childPath(newName)
	if err != nil {
		return errno(err)
	}
	if flags&unix.RENAME_NOREPLACE != 0 {
		err := unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
		if err == unix.EINVAL || err == unix.ENOSYS { // not supported underneath
			if _, lerr := os.Lstat(dst); lerr == nil {
				return syscall.EEXIST
			}
			err = syscall.Rename(src, dst)
		}
		return fs.ToErrno(err)
	}
	// A directory may replace an empty directory, but on disk the target
	// still holds its dir IV file, which must go first.
	var srcSt, dstSt syscall.Stat_t
	if syscall.Lstat(dst, &dstSt) == nil && dstSt.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		if err := syscall.Lstat(src, &srcSt); err != nil {
			return fs.ToErrno(err)
		}
		if srcSt.Dev == dstSt.Dev && srcSt.Ino == dstSt.Ino {
			return 0 // renaming a directory onto itself
		}
		if srcSt.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			return syscall.EISDIR
		}
		restore, err := n.vol.removeDirIV(dst)
		if err != nil {
			return errno(err)
		}
		n.vol.forgetIV(n.vol.ino(&dstSt)) // before the inode can be reused
		if err := syscall.Rename(src, dst); err != nil {
			restore()
			return fs.ToErrno(err)
		}
		return 0
	}
	return fs.ToErrno(syscall.Rename(src, dst))
}

func (n *node) Fsync(ctx context.Context, f fs.FileHandle, flags uint32) syscall.Errno {
	if n.IsDir() {
		p, err := n.vol.cipherPath(&n.Inode)
		if err != nil {
			return errno(err)
		}
		d, err := os.Open(p)
		if err != nil {
			return errno(err)
		}
		defer d.Close()
		return errno(d.Sync())
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.file == nil {
		return 0 // nothing open; every write already reached the cipher file
	}
	return errno(n.file.Sync())
}

func (n *node) Statfs(ctx context.Context, out *fuse.StatfsOut) syscall.Errno {
	var s syscall.Statfs_t
	if err := syscall.Statfs(n.vol.cipherDir, &s); err != nil {
		return fs.ToErrno(err)
	}
	out.FromStatfsT(&s)
	out.NameLen = maxNameLen
	return 0
}

// Symbolic links, hard links and special files are not supported.

func (n *node) Symlink(ctx context.Context, target, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	return nil, syscall.ENOTSUP
}

func (n *node) Link(ctx context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	return nil, syscall.ENOTSUP
}

func (n *node) Mknod(ctx context.Context, name string, mode, dev uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	return nil, syscall.ENOTSUP
}
