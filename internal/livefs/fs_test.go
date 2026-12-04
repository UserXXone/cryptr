//go:build linux

package livefs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/UserXXone/cryptr/internal/custom"
)

// marker is planted in plaintext names and contents; it must never appear in
// the cipher directory.
const marker = "PLAINMARKER"

// requireFUSE skips the test when this machine cannot mount FUSE file systems.
func requireFUSE(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("skipping: FUSE unavailable (/dev/fuse: %v)", err)
	}
	if _, err := exec.LookPath("fusermount3"); err != nil {
		t.Skip("skipping: FUSE unavailable (fusermount3 not on PATH)")
	}
}

// newVolume initialises a fresh cipher directory.
func newVolume(t *testing.T, s custom.Strength) (cipherDir string, master *[32]byte) {
	t.Helper()
	cipherDir = filepath.Join(t.TempDir(), "cipher")
	master = testMaster(t)
	if err := Init(cipherDir, master, s); err != nil {
		t.Fatalf("Init: %v", err)
	}
	return cipherDir, master
}

// mountT mounts cipherDir on a new temporary mountpoint. The mount is always
// removed in t.Cleanup (also when the test fails); unmount removes it early.
func mountT(t *testing.T, cipherDir string, master *[32]byte) (mnt string, unmount func()) {
	t.Helper()
	return mountTLog(t, cipherDir, master, nil)
}

// lockedBuffer is a bytes.Buffer safe for concurrent writers.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// mountTLog is mountT with the mount's warnings going to log.
func mountTLog(t *testing.T, cipherDir string, master *[32]byte, log io.Writer) (mnt string, unmount func()) {
	t.Helper()
	requireFUSE(t)
	mnt = t.TempDir()
	srv, err := Mount(cipherDir, mnt, master, MountOptions{Log: log})
	if err != nil {
		if errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "ermission denied") ||
			strings.Contains(err.Error(), "not permitted") {
			t.Skipf("skipping: mounting FUSE is not permitted here: %v", err)
		}
		t.Fatalf("Mount: %v", err)
	}
	var once sync.Once
	unmount = func() { once.Do(func() { unmountServer(t, srv, mnt) }) }
	t.Cleanup(unmount)
	return mnt, unmount
}

// mountMustFail calls Mount and returns its error. A mount that succeeds
// unexpectedly is removed again at once and fails the test.
func mountMustFail(t *testing.T, cipherDir, mnt string, master *[32]byte) error {
	t.Helper()
	srv, err := Mount(cipherDir, mnt, master, MountOptions{})
	if err == nil {
		unmountServer(t, srv, mnt)
		t.Fatalf("Mount(%s, %s) succeeded unexpectedly", cipherDir, mnt)
	}
	return err
}

func unmountServer(t *testing.T, srv *Server, mnt string) {
	t.Helper()
	var err error
	for range 40 {
		if err = srv.Unmount(); err == nil {
			srv.Wait()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("unmount %s: %v; forcing a lazy unmount", mnt, err)
	exec.Command("fusermount3", "-u", "-z", mnt).Run()
}

// isMounted reports whether path is a mountpoint in /proc/self/mounts.
func isMounted(t *testing.T, path string) bool {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 1 && f[1] == path {
			return true
		}
	}
	return false
}

func writeFileT(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func readFileT(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("read %s: got %d bytes %.40q, want %d bytes %.40q", path, len(got), got, len(want), want)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func wantErrno(t *testing.T, what string, err error, want syscall.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", what, err, want)
	}
}

// assertNoPlaintext checks that marker appears in no name and no content in
// the cipher directory (in Go and with grep).
func assertNoPlaintext(t *testing.T, cipherDir string) {
	t.Helper()
	files := 0
	err := filepath.WalkDir(cipherDir, func(p string, d iofs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.Contains(d.Name(), marker) {
			t.Errorf("plaintext name on disk: %s", p)
		}
		if d.Type().IsRegular() {
			files++
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if bytes.Contains(data, []byte(marker)) {
				t.Errorf("plaintext content on disk: %s", p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 2 {
		t.Fatalf("cipher dir holds only %d files; test wrote nothing?", files)
	}
	out, err := exec.Command("grep", "-r", "-a", "-l", marker, cipherDir).CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Errorf("grep -r %s %s: %v, output %q (want no match, exit 1)", marker, cipherDir, err, out)
	}
}

func TestInit(t *testing.T) {
	master := testMaster(t)
	dir := filepath.Join(t.TempDir(), "new")
	if err := Init(dir, master, custom.Ultra); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("created dir: %v %v", st, err)
	}
	n := NewNames(master)
	if _, extra, err := n.ReadDirIV(dir); err != nil || !bytes.Equal(extra, []byte{byte(custom.Ultra), FormatVersion}) {
		t.Fatalf("root dir IV: extra %v err %v", extra, err)
	}
	if got := listDir(t, dir); len(got) != 1 || got[0] != n.DirIVName() {
		t.Fatalf("cipher dir holds %v", got)
	}
	// Already initialised, so no longer empty.
	if err := Init(dir, master, custom.Fast); err == nil {
		t.Fatal("Init of an initialised dir succeeded")
	}
	// An existing empty directory is fine.
	empty := t.TempDir()
	if err := Init(empty, master, custom.Fast); err != nil {
		t.Fatalf("Init of an empty dir: %v", err)
	}
	// A non-empty directory is refused and left untouched.
	full := t.TempDir()
	writeFileT(t, filepath.Join(full, "x"), []byte("x"))
	if err := Init(full, master, custom.Fast); err == nil {
		t.Fatal("Init of a non-empty dir succeeded")
	}
	if got := listDir(t, full); len(got) != 1 || got[0] != "x" {
		t.Fatalf("non-empty dir changed: %v", got)
	}
	if err := Init(filepath.Join(t.TempDir(), "y"), master, custom.Strength(9)); err == nil {
		t.Fatal("Init with an invalid strength succeeded")
	}
}

func TestMountWrongKey(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt := t.TempDir()

	other := testMaster(t)
	err := mountMustFail(t, cipherDir, mnt, other)
	if !errors.Is(err, ErrNotVolume) || !strings.Contains(err.Error(), "wrong key or not a cryptr folder") {
		t.Fatalf("wrong key: %v", err)
	}
	if isMounted(t, mnt) {
		t.Fatal("something is mounted after a wrong key")
	}

	// A directory that was never initialised.
	if err := mountMustFail(t, t.TempDir(), mnt, master); !errors.Is(err, ErrNotVolume) {
		t.Fatalf("plain dir: %v", err)
	}
	// A corrupted root dir IV.
	ivPath := filepath.Join(cipherDir, NewNames(master).DirIVName())
	good, _ := os.ReadFile(ivPath)
	bad := append([]byte(nil), good...)
	bad[len(bad)-1] ^= 1
	writeFileT(t, ivPath, bad)
	if err := mountMustFail(t, cipherDir, mnt, master); !errors.Is(err, ErrNotVolume) {
		t.Fatalf("corrupt dir IV: %v", err)
	}
	// Valid dir IVs with a bad strength or format byte.
	for _, tc := range []struct {
		extra []byte
		want  string
	}{
		{nil, "unsupported folder format"},
		{[]byte{0, 0}, "unsupported folder format"},
		{[]byte{9}, "format v1"},
		{[]byte{9, FormatVersion}, "strength"},
	} {
		d := t.TempDir()
		if err := NewNames(master).CreateDirIV(d, tc.extra); err != nil {
			t.Fatal(err)
		}
		if err := mountMustFail(t, d, mnt, master); !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("root extra %v: %v, want %q", tc.extra, err, tc.want)
		}
	}
	// Mountpoint inside the cipher dir, or the cipher dir inside the mountpoint.
	writeFileT(t, ivPath, good)
	inner := filepath.Join(cipherDir, "mnt")
	os.Mkdir(inner, 0o700)
	mountMustFail(t, cipherDir, inner, master)
	mountMustFail(t, cipherDir, filepath.Dir(cipherDir), master)
	if isMounted(t, mnt) || isMounted(t, inner) || isMounted(t, filepath.Dir(cipherDir)) {
		t.Fatal("something is mounted after failed mounts")
	}
}

func TestMountBasicIO(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)

	if got := listDir(t, mnt); len(got) != 0 {
		t.Fatalf("fresh mount lists %v", got)
	}
	content := []byte(strings.Repeat(marker+" secret content. ", 500)) // ~10 KiB
	a := filepath.Join(mnt, marker+"-a.txt")
	writeFileT(t, a, content)
	readFileT(t, a, content)
	st, err := os.Stat(a)
	if err != nil || st.Size() != int64(len(content)) || !st.Mode().IsRegular() {
		t.Fatalf("stat: %v %v", st, err)
	}

	// Append.
	f, err := os.OpenFile(a, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("tail")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	content = append(content, "tail"...)
	readFileT(t, a, content)

	// Random-access overwrite and read.
	f, err = os.OpenFile(a, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("XYZ"), 4095); err != nil {
		t.Fatal(err)
	}
	copy(content[4095:], "XYZ")
	buf := make([]byte, 10)
	if _, err := f.ReadAt(buf, 4090); err != nil || !bytes.Equal(buf, content[4090:4100]) {
		t.Fatalf("ReadAt: %q %v", buf, err)
	}
	// Truncate through the handle (shrink mid-block), then grow.
	if err := f.Truncate(5000); err != nil {
		t.Fatal(err)
	}
	content = content[:5000]
	f.Close()
	readFileT(t, a, content)
	if err := os.Truncate(a, 9000); err != nil {
		t.Fatal(err)
	}
	content = append(content, make([]byte, 4000)...)
	readFileT(t, a, content)

	// Directories, rename, unlink, rmdir.
	d := filepath.Join(mnt, marker+"-dir")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(d); err != nil || !st.IsDir() {
		t.Fatalf("stat dir: %v %v", st, err)
	}
	b := filepath.Join(d, marker+"-b.txt")
	if err := os.Rename(a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a); !errors.Is(err, iofs.ErrNotExist) {
		t.Fatalf("old name after rename: %v", err)
	}
	readFileT(t, b, content)
	empty := filepath.Join(d, "empty")
	writeFileT(t, empty, nil)
	readFileT(t, empty, []byte{})
	if got := listDir(t, d); fmt.Sprint(got) != fmt.Sprint([]string{marker + "-b.txt", "empty"}) {
		t.Fatalf("dir lists %v", got)
	}
	if got := listDir(t, mnt); fmt.Sprint(got) != fmt.Sprint([]string{marker + "-dir"}) {
		t.Fatalf("root lists %v", got)
	}
	assertNoPlaintext(t, cipherDir)

	wantErrno(t, "rmdir non-empty", os.Remove(d), syscall.ENOTEMPTY)
	if err := os.Remove(empty); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	if got := listDir(t, mnt); len(got) != 0 {
		t.Fatalf("root lists %v after removing everything", got)
	}
	if got := listDir(t, cipherDir); len(got) != 1 {
		t.Fatalf("cipher dir holds %v after removing everything", got)
	}
}

func TestRemountPersistence(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Medium)
	v, err := openCore(cipherDir, master)
	if err != nil {
		t.Fatal(err)
	}
	if v.strength != custom.Medium {
		t.Fatalf("strength read back %v, want medium", v.strength)
	}

	files := map[string][]byte{
		"top.txt":           []byte("top level"),
		"d1/one.bin":        randBytes(t, 3*4096+17),
		"d1/d2/two.bin":     randBytes(t, 4096),
		"d1/d2/zero":        {},
		"d1/d2/d3/deep.txt": []byte("deep"),
	}
	mnt, unmount := mountT(t, cipherDir, master)
	os.MkdirAll(filepath.Join(mnt, "d1/d2/d3"), 0o755)
	os.Mkdir(filepath.Join(mnt, "emptydir"), 0o750)
	for name, data := range files {
		writeFileT(t, filepath.Join(mnt, name), data)
	}
	mtime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(mnt, "top.txt"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(mnt, "top.txt"), 0o600); err != nil {
		t.Fatal(err)
	}
	unmount()
	if isMounted(t, mnt) {
		t.Fatal("still mounted after unmount")
	}

	mnt2, _ := mountT(t, cipherDir, master)
	for name, data := range files {
		readFileT(t, filepath.Join(mnt2, name), data)
	}
	st, err := os.Stat(filepath.Join(mnt2, "top.txt"))
	if err != nil || !st.ModTime().Equal(mtime) || st.Mode().Perm() != 0o600 {
		t.Fatalf("top.txt after remount: %v %v", st, err)
	}
	if st, err := os.Stat(filepath.Join(mnt2, "emptydir")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o750 {
		t.Fatalf("emptydir after remount: %v %v", st, err)
	}
	if got := listDir(t, filepath.Join(mnt2, "d1/d2")); fmt.Sprint(got) != "[d3 two.bin zero]" {
		t.Fatalf("d1/d2 lists %v", got)
	}
}

func TestMountRenameDirWithFiles(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, unmount := mountT(t, cipherDir, master)
	p := func(s string) string { return filepath.Join(mnt, s) }

	if err := os.MkdirAll(p("a/b/c"), 0o755); err != nil {
		t.Fatal(err)
	}
	x, y, z := randBytes(t, 5000), randBytes(t, 100), randBytes(t, 9000)
	writeFileT(t, p("a/x"), x)
	writeFileT(t, p("a/b/y"), y)
	writeFileT(t, p("a/b/c/z"), z)
	// Keep a handle open across the renames.
	h, err := os.Open(p("a/b/c/z"))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	if err := os.Rename(p("a"), p("renamed")); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p("renamed/x"), x)
	readFileT(t, p("renamed/b/y"), y)
	readFileT(t, p("renamed/b/c/z"), z)
	// Into another directory, under a new name.
	os.Mkdir(p("other"), 0o755)
	if err := os.Rename(p("renamed/b"), p("other/moved")); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p("other/moved/y"), y)
	readFileT(t, p("other/moved/c/z"), z)
	if got := listDir(t, p("renamed")); fmt.Sprint(got) != "[x]" {
		t.Fatalf("renamed lists %v", got)
	}
	// New files in a moved directory.
	writeFileT(t, p("other/moved/c/new"), []byte("new"))
	got, err := io.ReadAll(h)
	if err != nil || !bytes.Equal(got, z) {
		t.Fatalf("open handle across renames: %d bytes, %v", len(got), err)
	}

	// File over file.
	if err := os.Rename(p("renamed/x"), p("other/moved/y")); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p("other/moved/y"), x)
	// Directory over an empty directory; over a non-empty one fails.
	// (os.Rename refuses directory targets itself, so use the syscall.)
	os.Mkdir(p("emptydir"), 0o755)
	if err := syscall.Rename(p("other/moved/c"), p("emptydir")); err != nil {
		t.Fatalf("dir over empty dir: %v", err)
	}
	readFileT(t, p("emptydir/z"), z)
	os.Mkdir(p("d2"), 0o755)
	wantErrno(t, "dir over non-empty dir", syscall.Rename(p("d2"), p("other")), syscall.ENOTEMPTY)
	wantErrno(t, "file over dir", syscall.Rename(p("n0"), p("d2")), syscall.ENOENT)
	writeFileT(t, p("n0"), nil)
	wantErrno(t, "file over dir", syscall.Rename(p("n0"), p("d2")), syscall.EISDIR)
	wantErrno(t, "dir over file", syscall.Rename(p("d2"), p("n0")), syscall.ENOTDIR)
	os.Remove(p("n0"))
	// RENAME_NOREPLACE and RENAME_EXCHANGE.
	writeFileT(t, p("n1"), []byte("1"))
	writeFileT(t, p("n2"), []byte("2"))
	if pathFront {
		// The FUSE 2 API of the path file system has no rename flags.
		if err := os.Rename(p("n1"), p("n3")); err != nil {
			t.Fatal(err)
		}
	} else {
		err = unix.Renameat2(unix.AT_FDCWD, p("n1"), unix.AT_FDCWD, p("n2"), unix.RENAME_NOREPLACE)
		wantErrno(t, "RENAME_NOREPLACE onto existing", err, syscall.EEXIST)
		if err := unix.Renameat2(unix.AT_FDCWD, p("n1"), unix.AT_FDCWD, p("n3"), unix.RENAME_NOREPLACE); err != nil {
			t.Fatalf("RENAME_NOREPLACE: %v", err)
		}
		err = unix.Renameat2(unix.AT_FDCWD, p("n2"), unix.AT_FDCWD, p("n3"), unix.RENAME_EXCHANGE)
		wantErrno(t, "RENAME_EXCHANGE", err, syscall.ENOTSUP)
	}
	readFileT(t, p("n2"), []byte("2"))
	readFileT(t, p("n3"), []byte("1"))
	h.Close()

	unmount()
	mnt, _ = mountT(t, cipherDir, master)
	readFileT(t, p("other/moved/y"), x)
	readFileT(t, p("emptydir/z"), z)
	readFileT(t, p("emptydir/new"), []byte("new"))
	if got := listDir(t, mnt); fmt.Sprint(got) != "[d2 emptydir n2 n3 other renamed]" {
		t.Fatalf("root lists %v after remount", got)
	}
}

func TestMountAppendAndTrunc(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)
	p := filepath.Join(mnt, "log")

	writeFileT(t, p, []byte("abc"))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	// O_APPEND ignores the position: these land at the end.
	for _, s := range []string{"def", strings.Repeat("g", 5000)} {
		if _, err := f.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	want := "abcdef" + strings.Repeat("g", 5000)
	readFileT(t, p, []byte(want))

	// O_TRUNC empties the file, then it is rewritten.
	f, err = os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := f.Stat(); st.Size() != 0 {
		t.Fatalf("size after O_TRUNC: %d", st.Size())
	}
	f.Write([]byte("fresh"))
	f.Close()
	readFileT(t, p, []byte("fresh"))
	// O_CREATE|O_TRUNC on an existing file.
	writeFileT(t, p, []byte("again"))
	readFileT(t, p, []byte("again"))

	// Truncate by path (no open handle): shrink, grow, to zero.
	if err := os.Truncate(p, 2); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p, []byte("ag"))
	if err := os.Truncate(p, 4097); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p, append([]byte("ag"), make([]byte, 4095)...))
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	readFileT(t, p, []byte{})

	// Two O_APPEND handles appending records concurrently: nothing lost or torn.
	const records = 300
	rec := func(w, i int) string { return fmt.Sprintf("w%d-%04d|%s\n", w, i, strings.Repeat("r", 90)) }
	var wg sync.WaitGroup
	for w := range 2 {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer f.Close()
			for i := range records {
				if _, err := f.Write([]byte(rec(w, i))); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2*records {
		t.Fatalf("%d lines after concurrent appends, want %d", len(lines), 2*records)
	}
	seen := map[string]bool{}
	for _, l := range lines {
		seen[l+"\n"] = true
	}
	for w := range 2 {
		for i := range records {
			if !seen[rec(w, i)] {
				t.Fatalf("record %q missing or torn", rec(w, i))
			}
		}
	}
}

func TestMountConcurrentWriters(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, _ := mountT(t, cipherDir, master)
	p := filepath.Join(mnt, "shared")

	// Two handles on the same file write interleaved 3000-byte chunks
	// (straddling block boundaries) concurrently.
	const chunk, chunks = 3000, 64
	want := randBytes(t, chunk*chunks)
	var hs [2]*os.File
	for i := range hs {
		f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		hs[i] = f
	}
	var wg sync.WaitGroup
	for w := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < chunks; i += 2 {
				// Highest chunks first, so writes past EOF and gap fills race too.
				j := chunks - 1 - i
				if _, err := hs[w].WriteAt(want[j*chunk:(j+1)*chunk], int64(j*chunk)); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	for _, f := range hs {
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	got := make([]byte, len(want))
	if _, err := hs[1].ReadAt(got, 0); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("handle read after concurrent writes: %v, equal %v", err, bytes.Equal(got, want))
	}
	readFileT(t, p, want)
}

func TestMountLargeFileCmp(t *testing.T) {
	if _, err := exec.LookPath("cmp"); err != nil {
		t.Skip("cmp not on PATH")
	}
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, unmount := mountT(t, cipherDir, master)

	src := filepath.Join(t.TempDir(), "big.bin")
	writeFileT(t, src, randBytes(t, 3<<20+123))
	dst := filepath.Join(mnt, "big.bin")
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	in.Close()
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmp", src, dst).CombinedOutput(); err != nil {
		t.Fatalf("cmp: %v %s", err, out)
	}
	unmount()
	mnt, _ = mountT(t, cipherDir, master)
	if out, err := exec.Command("cmp", src, filepath.Join(mnt, "big.bin")).CombinedOutput(); err != nil {
		t.Fatalf("cmp after remount: %v %s", err, out)
	}
	// The cipher file is the plaintext plus 32 + 58 bytes per 4 KiB block.
	ents, _ := os.ReadDir(cipherDir)
	for _, e := range ents {
		if e.Name() == NewNames(master).DirIVName() {
			continue
		}
		info, _ := e.Info()
		if want := CipherSize(3<<20 + 123); info.Size() != want {
			t.Fatalf("cipher file size %d, want %d", info.Size(), want)
		}
	}
}

func TestSQLiteOnMount(t *testing.T) {
	if err := exec.Command("python3", "-c", "import sqlite3").Run(); err != nil {
		t.Skipf("python3 with sqlite3 unavailable: %v", err)
	}
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, unmount := mountT(t, cipherDir, master)
	db := filepath.Join(mnt, "db", "test.sqlite")
	if err := os.Mkdir(filepath.Dir(db), 0o755); err != nil {
		t.Fatal(err)
	}
	const script = `
import sqlite3, sys
path, mode = sys.argv[1], sys.argv[2]
con = sqlite3.connect(path)
if mode == "write":
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, payload BLOB)")
    con.execute("CREATE INDEX t_name ON t(name)")
    for tx in range(50):
        with con:
            for i in range(100):
                n = tx * 100 + i
                con.execute("INSERT INTO t (name, payload) VALUES (?, ?)", ("row-%d" % n, bytes([n % 256]) * (n % 700)))
    with con:
        con.execute("DELETE FROM t WHERE id % 7 = 0")
        con.execute("UPDATE t SET payload = zeroblob(300) WHERE id % 5 = 0")
    con.execute("VACUUM")
print(con.execute("PRAGMA integrity_check").fetchone()[0], con.execute("SELECT count(*) FROM t").fetchone()[0])
con.close()
`
	run := func(mode string) string {
		t.Helper()
		out, err := exec.Command("python3", "-c", script, db, mode).CombinedOutput()
		if err != nil {
			t.Fatalf("python3 %s: %v\n%s", mode, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	want := fmt.Sprintf("ok %d", 5000-5000/7)
	if got := run("write"); got != want {
		t.Fatalf("after writing: %q, want %q", got, want)
	}
	unmount()
	mnt, _ = mountT(t, cipherDir, master)
	db = filepath.Join(mnt, "db", "test.sqlite")
	if got := run("check"); got != want {
		t.Fatalf("after remount: %q, want %q", got, want)
	}
}

func TestMountCorruptFiles(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	mnt, unmount := mountT(t, cipherDir, master)
	orig := map[string][]byte{}
	for _, name := range []string{"badsize", "badtail", "tampered"} {
		orig[name] = randBytes(t, 5000)
		writeFileT(t, filepath.Join(mnt, name), orig[name])
	}
	writeFileT(t, filepath.Join(mnt, "fine"), []byte("fine"))
	unmount()

	iv, _, err := NewNames(master).ReadDirIV(cipherDir)
	if err != nil {
		t.Fatal(err)
	}
	cpath := func(name string) string {
		enc, err := NewNames(master).Encrypt(iv, name)
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Join(cipherDir, enc)
	}
	// A size no cipher file can have (as after a crash mid-append), a valid
	// size with a cut last block, and a flipped bit.
	if err := os.Truncate(cpath("badsize"), CipherSize(4096)+30); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(cpath("badtail"), os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte{1, 2, 3})
	f.Close()
	data, _ := os.ReadFile(cpath("tampered"))
	data[HeaderLen+100] ^= 0x40
	writeFileT(t, cpath("tampered"), data)
	// Junk the volume never wrote: skipped by readdir.
	writeFileT(t, filepath.Join(cipherDir, "not-an-encrypted-name"), []byte("junk"))

	var log lockedBuffer
	mnt, _ = mountTLog(t, cipherDir, master, &log)
	p := func(s string) string { return filepath.Join(mnt, s) }
	if got := listDir(t, mnt); fmt.Sprint(got) != "[badsize badtail fine tampered]" {
		t.Fatalf("root lists %v", got)
	}
	// A torn tail: the whole blocks before it read, it shows as one more
	// byte, which fails to read, and changes are refused.
	if st, err := os.Stat(p("badsize")); err != nil || st.Size() != 4097 {
		t.Fatalf("stat with invalid size: %v, %v; want size 4097", st, err)
	}
	_, err = os.ReadFile(p("badsize"))
	wantErrno(t, "read with invalid size", err, syscall.EIO)
	bf, err := os.OpenFile(p("badsize"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 4096)
	if _, err := bf.ReadAt(part, 0); err != nil || !bytes.Equal(part, orig["badsize"][:4096]) {
		t.Fatalf("readable part of a torn file: %v", err)
	}
	_, err = bf.WriteAt([]byte("x"), 0)
	wantErrno(t, "write to a torn file", err, syscall.EIO)
	bf.Close()
	if l := log.String(); strings.Count(l, "warning: /badsize is damaged") != 1 || !strings.Contains(l, "cryptr repair") {
		t.Fatalf("mount log: %q, want one warning about /badsize", l)
	}
	_, err = os.ReadFile(p("badtail"))
	wantErrno(t, "read with a cut last block", err, syscall.EIO)
	_, err = os.ReadFile(p("tampered"))
	wantErrno(t, "read tampered", err, syscall.EIO)
	// Blocks before the damage still read.
	tf, err := os.Open(p("tampered"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tf.ReadAt(make([]byte, 100), 4096); err != nil {
		t.Fatalf("intact block of a tampered file: %v", err)
	}
	tf.Close()
	readFileT(t, p("fine"), []byte("fine"))

	// A damaged file can be emptied with O_TRUNC and reused, or removed.
	writeFileT(t, p("badsize"), []byte("rewritten"))
	readFileT(t, p("badsize"), []byte("rewritten"))
	if err := os.Remove(p("tampered")); err != nil {
		t.Fatalf("remove tampered: %v", err)
	}
	if err := os.Truncate(p("badtail"), 0); err != nil {
		t.Fatalf("truncate badtail: %v", err)
	}
	readFileT(t, p("badtail"), []byte{})
	if got := listDir(t, mnt); fmt.Sprint(got) != "[badsize badtail fine]" {
		t.Fatalf("root lists %v", got)
	}
}

// TestDoubleMount: a cipher directory that is already mounted cannot be
// mounted a second time; the lock leaves nothing on disk and goes away with
// the first mount.
func TestDoubleMount(t *testing.T) {
	cipherDir, master := newVolume(t, custom.Fast)
	before := listDir(t, cipherDir)
	_, unmount := mountT(t, cipherDir, master)
	mnt2 := t.TempDir()
	err := mountMustFail(t, cipherDir, mnt2, master)
	if !strings.Contains(err.Error(), "already mounted") {
		t.Fatalf("second mount: %v", err)
	}
	if isMounted(t, mnt2) {
		t.Fatal("second mountpoint is mounted")
	}
	unmount()
	if got := listDir(t, cipherDir); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("cipher dir changed: %v -> %v", before, got)
	}
	mnt3, _ := mountT(t, cipherDir, master)
	writeFileT(t, filepath.Join(mnt3, "f"), []byte("x"))
}
