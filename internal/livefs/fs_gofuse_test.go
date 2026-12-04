//go:build linux && !cgofuse

package livefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/UserXXone/cryptr/internal/custom"
)

func TestMountUnsupportedAndLimits(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)
	p := func(s string) string { return filepath.Join(mnt, s) }
	writeFileT(t, p("f"), []byte("x"))

	wantErrno(t, "symlink", os.Symlink("f", p("link")), syscall.ENOTSUP)
	wantErrno(t, "hardlink", os.Link(p("f"), p("hard")), syscall.ENOTSUP)
	wantErrno(t, "mkfifo", syscall.Mkfifo(p("fifo"), 0o644), syscall.ENOTSUP)
	wantErrno(t, "setxattr", unix.Setxattr(p("f"), "user.k", []byte("v"), 0), syscall.ENOTSUP)
	_, err := unix.Getxattr(p("f"), "user.k", make([]byte, 64))
	wantErrno(t, "getxattr", err, syscall.ENOTSUP)

	long := strings.Repeat("n", 175)
	writeFileT(t, p(long), []byte("long"))
	readFileT(t, p(long), []byte("long"))
	wantErrno(t, "176-byte name", os.WriteFile(p(long+"n"), nil, 0o644), syscall.ENAMETOOLONG)

	var sfs syscall.Statfs_t
	if err := syscall.Statfs(mnt, &sfs); err != nil {
		t.Fatal(err)
	}
	if sfs.Namelen != 175 || sfs.Blocks == 0 {
		t.Fatalf("statfs: namelen %d blocks %d", sfs.Namelen, sfs.Blocks)
	}

	// fsync on files and directories.
	f, err := os.OpenFile(p("f"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatalf("fsync file: %v", err)
	}
	f.Close()
	d, err := os.Open(mnt)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Sync(); err != nil {
		t.Fatalf("fsync dir: %v", err)
	}
	d.Close()

	// An unlinked file stays usable through its open handle.
	f, err = os.OpenFile(p("f"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(p("f")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("yz"), 1); err != nil {
		t.Fatalf("write unlinked: %v", err)
	}
	buf := make([]byte, 3)
	if _, err := f.ReadAt(buf, 0); err != nil || string(buf) != "xyz" {
		t.Fatalf("read unlinked: %q %v", buf, err)
	}
	if st, err := f.Stat(); err != nil || st.Size() != 3 {
		t.Fatalf("fstat unlinked: %v %v", st, err)
	}
}

// asNobody runs a shell command as uid/gid 65534 and returns its output.
func asNobody(t *testing.T, script string) (string, error) {
	t.Helper()
	cmd := exec.Command("setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "sh", "-c", script)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func TestMountAllowOther(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to act as a second user")
	}
	if _, err := exec.LookPath("setpriv"); err != nil {
		t.Skip("setpriv not on PATH")
	}
	requireFUSE(t)
	cipherDir, master := newVolume(t, custom.Fast)
	mnt := t.TempDir()
	os.Chmod(filepath.Dir(mnt), 0o755) // let the other user reach the mountpoint
	srv, err := Mount(cipherDir, mnt, master, MountOptions{AllowOther: true})
	if err != nil {
		t.Fatalf("Mount with allow_other: %v", err)
	}
	t.Cleanup(func() { unmountServer(t, srv, mnt) })

	data, _ := os.ReadFile("/proc/self/mounts")
	var opts string
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 3 && f[1] == mnt {
			opts = f[2] + " " + f[3]
		}
	}
	for _, want := range []string{"fuse.cryptr", "allow_other", "default_permissions"} {
		if !strings.Contains(opts, want) {
			t.Fatalf("mount options %q lack %q", opts, want)
		}
	}

	// The README's MySQL steps, with uid 65534 standing in for mysql:
	// a data directory owned by the service user, 0750.
	datadir := filepath.Join(mnt, "mysql")
	if err := os.Mkdir(datadir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(datadir, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(datadir, 0o750); err != nil {
		t.Fatal(err)
	}
	probe := "umask 007; echo hello > " + datadir + "/probe && cat " + datadir + "/probe"
	// The mount root shows the cipher dir's 0700 (from init), so the
	// service user cannot even reach its data directory...
	if out, err := asNobody(t, probe); err == nil {
		t.Fatalf("other user passed a 0700 mount root: %q", out)
	}
	// ...until the root is opened for traversal (README: chmod 711), which
	// sets the mode of the encrypted folder itself. Listing stays closed.
	if err := os.Chmod(mnt, 0o711); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(cipherDir); err != nil || st.Mode().Perm() != 0o711 {
		t.Fatalf("encrypted folder after chmod 711 on the mount root: %v %v", st, err)
	}
	if out, err := asNobody(t, probe); err != nil || out != "hello" {
		t.Fatalf("service user in its data directory: %q %v", out, err)
	}
	if out, err := asNobody(t, "ls "+mnt); err == nil {
		t.Fatalf("other user listed a 0711 root: %q", out)
	}
	if st, err := os.Stat(datadir + "/probe"); err != nil || st.Sys().(*syscall.Stat_t).Uid != 65534 || st.Mode().Perm() != 0o660 {
		t.Fatalf("file created by the service user: %v %v", st, err)
	}

	if err := os.Chmod(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	// Root's private file is closed to the other user; a shared dir is not.
	writeFileT(t, filepath.Join(mnt, "private"), []byte("root only"))
	os.Chmod(filepath.Join(mnt, "private"), 0o600)
	os.Mkdir(filepath.Join(mnt, "shared"), 0o777)
	os.Chmod(filepath.Join(mnt, "shared"), 0o777)
	if out, err := asNobody(t, "cat "+filepath.Join(mnt, "private")); err == nil {
		t.Fatalf("other user read a 0600 root file: %q", out)
	}
	own := filepath.Join(mnt, "shared", "mine")
	if out, err := asNobody(t, "umask 077; echo hello > "+own+" && cat "+own); err != nil || out != "hello" {
		t.Fatalf("other user writing its own file: %q %v", out, err)
	}
	st, err := os.Stat(own)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Sys().(*syscall.Stat_t); s.Uid != 65534 || s.Gid != 65534 || st.Mode().Perm() != 0o600 {
		t.Fatalf("file created by the other user: uid %d gid %d mode %v", s.Uid, s.Gid, st.Mode())
	}
}

func TestMountReadOnlyCipherFile(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)
	p := filepath.Join(mnt, "f")
	writeFileT(t, p, []byte("original"))
	iv, _, _ := NewNames(master).ReadDirIV(cipherDir)
	enc, _ := NewNames(master).Encrypt(iv, "f")
	cpath := filepath.Join(cipherDir, enc)
	// An immutable file cannot be opened for writing, even by root.
	if out, err := exec.Command("chattr", "+i", cpath).CombinedOutput(); err != nil {
		t.Skipf("chattr +i unavailable: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("chattr", "-i", cpath).Run() })

	r, err := os.Open(p)
	if err != nil {
		t.Fatalf("read-only open of a read-only cipher file: %v", err)
	}
	defer r.Close()
	buf := make([]byte, 8)
	if _, err := r.ReadAt(buf, 0); err != nil || string(buf) != "original" {
		t.Fatalf("read: %q %v", buf, err)
	}
	if _, err := os.OpenFile(p, os.O_WRONLY, 0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("write open of an immutable cipher file: %v", err)
	}
	// Once writable again, a writer joins the reader on the same Content.
	if out, err := exec.Command("chattr", "-i", cpath).CombinedOutput(); err != nil {
		t.Fatalf("chattr -i: %v %s", err, out)
	}
	w, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("write open after chattr -i: %v", err)
	}
	if _, err := w.WriteAt([]byte("CHANGED!"), 0); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := r.ReadAt(buf, 0); err != nil || string(buf) != "CHANGED!" {
		t.Fatalf("reader after the write: %q %v", buf, err)
	}
}

func TestMountFallocate(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)
	p := filepath.Join(mnt, "f")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write([]byte("abc"))
	if err := unix.Fallocate(int(f.Fd()), 0, 0, 10000); err != nil {
		t.Fatalf("fallocate: %v", err)
	}
	if err := unix.Fallocate(int(f.Fd()), 0, 0, 100); err != nil { // inside: no change
		t.Fatalf("fallocate inside the file: %v", err)
	}
	wantErrno(t, "fallocate KEEP_SIZE", unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, 20000), syscall.ENOTSUP)
	readFileT(t, p, append([]byte("abc"), make([]byte, 9997)...))
}

// TestMkdirReplacesStaleIV: a new directory's IV is cached under its inode
// number at once, replacing a stale entry left by an earlier directory with
// the same inode number (simulated here by a test hook). Names inside it are
// then encrypted with its real IV and survive a remount.
func TestMkdirReplacesStaleIV(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mkdirHook = func(v *volume, p string) {
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return
		}
		v.mu.Lock()
		v.ivs[v.ino(&st)] = [16]byte{0xde, 0xad, 0xbe, 0xef}
		v.mu.Unlock()
	}
	defer func() { mkdirHook = nil }()
	mnt, unmount := mountT(t, cipherDir, master)
	if err := os.Mkdir(filepath.Join(mnt, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(mnt, "d", "f"), []byte("data"))
	unmount()
	mkdirHook = nil

	mnt2, _ := mountT(t, cipherDir, master)
	readFileT(t, filepath.Join(mnt2, "d", "f"), []byte("data"))
}
