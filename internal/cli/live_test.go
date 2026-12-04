//go:build linux

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/keys"
	"github.com/UserXXone/cryptr/internal/livefs"
)

// masterOf unwraps the key file with the current CRYPTR_PASSWORD.
func masterOf(t *testing.T, key string) *[32]byte {
	t.Helper()
	kf, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	m, err := keys.UnwrapMaster(kf, []byte(os.Getenv("CRYPTR_PASSWORD")))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func mounted(t *testing.T, path string) bool {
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

func TestInitCommand(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	keygen(t, key)
	vol := filepath.Join(dir, "vol")
	code, out, e := run("init", "-k", key, "--strength", "medium", vol)
	if code != 0 || !strings.Contains(out, "initialized") {
		t.Fatalf("init: code %d out %q err %q", code, out, e)
	}
	n := livefs.NewNames(masterOf(t, key))
	_, extra, err := n.ReadDirIV(vol)
	if err != nil || !bytes.Equal(extra, []byte{byte(custom.Medium), livefs.FormatVersion}) {
		t.Fatalf("root dir IV: extra %v err %v", extra, err)
	}
	// Default strength is fast.
	vol2 := filepath.Join(dir, "vol2")
	if code, _, e := run("init", "-k", key, vol2); code != 0 {
		t.Fatalf("init default strength: %d %s", code, e)
	}
	if _, extra, _ := n.ReadDirIV(vol2); !bytes.Equal(extra, []byte{byte(custom.Fast), livefs.FormatVersion}) {
		t.Fatalf("default strength byte %v", extra)
	}
	// Refuses a non-empty directory (including an initialised one).
	full := filepath.Join(dir, "full")
	os.Mkdir(full, 0o755)
	os.WriteFile(filepath.Join(full, "x"), []byte("x"), 0o644)
	for _, d := range []string{vol, full} {
		code, _, e := run("init", "-k", key, d)
		if code != 1 || !strings.Contains(e, "not empty") {
			t.Fatalf("init %s: code %d err %q", d, code, e)
		}
	}
	if ents, _ := os.ReadDir(full); len(ents) != 1 {
		t.Fatalf("non-empty dir changed: %v", ents)
	}
}

// mountMustFail runs "cryptr mount" with args, which must fail, and returns
// its exit code and stderr. If it mounts mnt instead, the mount is removed
// at once and the test fails (rather than hanging in the mount command).
func mountMustFail(t *testing.T, mnt string, args ...string) (int, string) {
	t.Helper()
	stderr := &syncBuffer{}
	ch := make(chan int, 1)
	go func() {
		ch <- Run(append([]string{"mount"}, args...), strings.NewReader(""), &bytes.Buffer{}, stderr)
	}()
	deadline := time.After(30 * time.Second)
	for {
		select {
		case code := <-ch:
			return code, stderr.String()
		case <-deadline:
			t.Fatalf("mount %v did not return: %s", args, stderr.String())
		case <-time.After(20 * time.Millisecond):
			if mounted(t, mnt) {
				exec.Command("fusermount3", "-u", "-z", mnt).Run()
				<-ch
				t.Fatalf("mount %v succeeded unexpectedly: %s", args, stderr.String())
			}
		}
	}
}

func TestMountWrongPasswordOrKey(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "right")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	keygen(t, key)
	vol := filepath.Join(dir, "vol")
	if code, _, e := run("init", "-k", key, vol); code != 0 {
		t.Fatalf("init: %d %s", code, e)
	}
	mnt := t.TempDir()

	t.Setenv("CRYPTR_PASSWORD", "wrong")
	code, e := mountMustFail(t, mnt, "-k", key, vol, mnt)
	if code != 1 || !strings.Contains(e, "wrong password") || mounted(t, mnt) {
		t.Fatalf("wrong password: code %d err %q mounted %v", code, e, mounted(t, mnt))
	}
	// Right password, but a key file that does not belong to the folder.
	t.Setenv("CRYPTR_PASSWORD", "right")
	other := filepath.Join(dir, "other")
	keygen(t, other)
	code, e = mountMustFail(t, mnt, "-k", other, vol, mnt)
	if code != 1 || !strings.Contains(e, "wrong key or not a cryptr folder") || mounted(t, mnt) {
		t.Fatalf("wrong key file: code %d err %q mounted %v", code, e, mounted(t, mnt))
	}
	// A folder that was never initialised.
	code, e = mountMustFail(t, mnt, "-k", key, t.TempDir(), mnt)
	if code != 1 || !strings.Contains(e, "wrong key or not a cryptr folder") || mounted(t, mnt) {
		t.Fatalf("plain folder: code %d err %q", code, e)
	}
	if ents, _ := os.ReadDir(mnt); len(ents) != 0 {
		t.Fatalf("mountpoint changed: %v", ents)
	}
}

func TestLiveUsageExit2(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "x")
	cases := [][]string{
		{"init", "dir"},
		{"init", "-k", "k"},
		{"init", "-k", "k", "a", "b"},
		{"init", "-k", "k", "--strength", "bogus", "dir"},
		{"mount", "dir", "mnt"},
		{"mount", "-k", "k", "dir"},
		{"mount", "-k", "k", "dir", "mnt", "extra"},
		{"mount", "-k", "k", "--bogus", "dir", "mnt"},
		{"umount"},
		{"umount", "a", "b"},
	}
	for _, c := range cases {
		code, _, e := run(c...)
		if code != 2 || !strings.Contains(e, "Usage") {
			t.Errorf("%v: code %d stderr %q", c, code, e)
		}
	}
	if _, out, _ := run("help"); !strings.Contains(out, "mount") || !strings.Contains(out, "umount") || !strings.Contains(out, "init") {
		t.Errorf("help lacks the live commands: %q", out)
	}
}

// syncBuffer is a bytes.Buffer safe for one writer and one reader goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startMount runs "cryptr mount" in the background until it is mounted.
func startMount(t *testing.T, key, vol, mnt string) (stderr *syncBuffer, exit <-chan int) {
	t.Helper()
	stderr = &syncBuffer{}
	ch := make(chan int, 1)
	go func() {
		ch <- Run([]string{"mount", "-k", key, vol, mnt}, strings.NewReader(""), &bytes.Buffer{}, stderr)
	}()
	t.Cleanup(func() {
		if mounted(t, mnt) {
			exec.Command("fusermount3", "-u", "-z", mnt).Run()
		}
	})
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		select {
		case code := <-ch:
			if e := stderr.String(); strings.Contains(e, "ermission denied") || strings.Contains(e, "not permitted") {
				t.Skipf("skipping: mounting FUSE is not permitted here: %s", e)
			}
			t.Fatalf("mount exited early: %d %s", code, stderr.String())
		default:
		}
		if mounted(t, mnt) && strings.Contains(stderr.String(), "Ctrl-C") {
			return stderr, ch
		}
	}
	t.Fatalf("not mounted after 20s: %s", stderr.String())
	return nil, nil
}

func waitExit(t *testing.T, exit <-chan int, stderr *syncBuffer) int {
	t.Helper()
	select {
	case code := <-exit:
		return code
	case <-time.After(20 * time.Second):
		t.Fatalf("mount did not return: %s", stderr.String())
		return -1
	}
}

func TestMountUmountCommands(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("skipping: FUSE unavailable (/dev/fuse: %v)", err)
	}
	if _, err := exec.LookPath("fusermount3"); err != nil {
		t.Skip("skipping: FUSE unavailable (fusermount3 not on PATH)")
	}
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	keygen(t, key)
	vol := filepath.Join(dir, "vol")
	if code, _, e := run("init", "-k", key, vol); code != 0 {
		t.Fatalf("init: %d %s", code, e)
	}
	mnt := t.TempDir()

	// Signals are delivered through the hook, not to the test process.
	sigs := make(chan chan<- os.Signal, 1)
	var caught []os.Signal
	old := signalNotify
	signalNotify = func(c chan<- os.Signal, s ...os.Signal) {
		caught = s
		sigs <- c
	}
	defer func() { signalNotify = old }()

	// Unmounted with "cryptr umount".
	stderr, exit := startMount(t, key, vol, mnt)
	if want := "mounted " + vol + " at " + mnt + " (Ctrl-C to unmount)"; !strings.Contains(stderr.String(), want) {
		t.Fatalf("stderr %q lacks %q", stderr.String(), want)
	}
	<-sigs
	for _, want := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !slices.Contains(caught, want) {
			t.Fatalf("mount does not catch %v (catches %v)", want, caught)
		}
	}
	if err := os.WriteFile(filepath.Join(mnt, "hello.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A second mount of the same folder is refused while this one runs.
	mnt2 := t.TempDir()
	if code, e := mountMustFail(t, mnt2, "-k", key, vol, mnt2); code != 1 || !strings.Contains(e, "already mounted") {
		t.Fatalf("second mount: code %d stderr %q", code, e)
	}
	<-sigs // the second mount registered its signals before failing
	if code, _, e := run("umount", mnt); code != 0 {
		t.Fatalf("umount: %d %s", code, e)
	}
	if code := waitExit(t, exit, stderr); code != 0 || mounted(t, mnt) {
		t.Fatalf("mount exit %d, still mounted %v: %s", code, mounted(t, mnt), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(mnt, "hello.txt")); err == nil {
		t.Fatal("plaintext visible after unmount")
	}

	// Unmounted by Ctrl-C (SIGINT); the file is still there.
	stderr, exit = startMount(t, key, vol, mnt)
	c := <-sigs
	if got, err := os.ReadFile(filepath.Join(mnt, "hello.txt")); err != nil || string(got) != "hello" {
		t.Fatalf("after remount: %q %v", got, err)
	}
	c <- os.Interrupt
	if code := waitExit(t, exit, stderr); code != 0 || mounted(t, mnt) {
		t.Fatalf("mount exit %d after SIGINT, still mounted %v: %s", code, mounted(t, mnt), stderr.String())
	}

	// Unmounted by SIGHUP (the terminal went away).
	stderr, exit = startMount(t, key, vol, mnt)
	c = <-sigs
	c <- syscall.SIGHUP
	if code := waitExit(t, exit, stderr); code != 0 || mounted(t, mnt) {
		t.Fatalf("mount exit %d after SIGHUP, still mounted %v: %s", code, mounted(t, mnt), stderr.String())
	}

	// umount of something that is not mounted fails.
	if code, _, _ := run("umount", mnt); code != 1 {
		t.Fatalf("umount of a plain dir: code %d", code)
	}
}

// TestRepairCommand: a file whose append was torn reads as damaged; repair
// --dry-run reports it (exit 1), repair cuts it back and keeps a copy, and a
// second run finds nothing.
func TestRepairCommand(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	key := filepath.Join(dir, "k.key")
	keygen(t, key)
	vol := filepath.Join(dir, "vault")
	if code, _, e := run("init", "-k", key, vol); code != 0 {
		t.Fatalf("init: %s", e)
	}
	master := masterOf(t, key)
	n := livefs.NewNames(master)
	iv, _, err := n.ReadDirIV(vol)
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := n.Encrypt(iv, "db.sqlite")
	cp := filepath.Join(vol, enc)
	f, _ := os.OpenFile(cp, os.O_RDWR|os.O_CREATE, 0o600)
	c, err := livefs.OpenContent(f, master, custom.Fast)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteAt(bytes.Repeat([]byte("x"), 6000), 0); err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.Truncate(cp, livefs.CipherSize(4096)+40)

	code, out, e := run("repair", "-k", key, "--dry-run", vol)
	if code != 1 || !strings.Contains(e, "/db.sqlite: torn tail") || !strings.Contains(out, "1 to repair") {
		t.Fatalf("dry run: exit %d\n%s\n%s", code, out, e)
	}
	code, out, e = run("repair", "-k", key, vol)
	if code != 0 || !strings.Contains(out, "1 repaired") || !strings.Contains(out, ".repair-") {
		t.Fatalf("repair: exit %d\n%s\n%s", code, out, e)
	}
	backups, _ := filepath.Glob(vol + ".repair-*")
	if len(backups) != 1 {
		t.Fatalf("backup dirs: %v", backups)
	}
	if fi, err := os.Stat(cp); err != nil || fi.Size() != livefs.CipherSize(4096) {
		t.Fatalf("repaired size: %v %v", fi, err)
	}
	code, out, _ = run("repair", "-k", key, vol)
	if code != 0 || !strings.Contains(out, "checked 1 file(s): 0 repaired, 0 damaged") {
		t.Fatalf("second run: exit %d %s", code, out)
	}
}
