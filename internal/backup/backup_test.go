package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/keys"
	"github.com/UserXXone/cryptr/internal/stream"
	"github.com/UserXXone/cryptr/internal/textenc"
)

func testMaster(t *testing.T) *[32]byte {
	t.Helper()
	var m [32]byte
	if _, err := rand.Read(m[:]); err != nil {
		t.Fatal(err)
	}
	return &m
}

func write(t *testing.T, path string, data []byte, mode os.FileMode, mt time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func sealOpts(out string) SealOptions {
	return SealOptions{OutDir: out, Strength: custom.Fast}
}

func TestSealOpenTree(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	src := filepath.Join(root, "proj")
	big := make([]byte, 200*1024)
	rand.Read(big)
	mt := time.Date(2020, 5, 6, 7, 8, 9, 0, time.UTC)
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"a.txt":          {[]byte("hello"), 0o644},
		"sub/empty":      {nil, 0o600},
		"sub/deep/b.bin": {big, 0o755},
	}
	for n, f := range files {
		write(t, filepath.Join(src, n), f.data, f.mode, mt)
	}
	sealed := filepath.Join(root, "sealed")
	n, err := SealPaths(m, []string{src}, sealOpts(sealed))
	if err != nil || n != 3 {
		t.Fatalf("seal: n=%d err=%v", n, err)
	}
	out := filepath.Join(root, "out")
	n, err = OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out})
	if err != nil || n != 3 {
		t.Fatalf("open: n=%d err=%v", n, err)
	}
	for name, f := range files {
		p := filepath.Join(out, "proj", filepath.FromSlash(name))
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, f.data) {
			t.Errorf("%s: content differs", name)
		}
		st, _ := os.Stat(p)
		if st.Mode().Perm() != f.mode {
			t.Errorf("%s: mode %v want %v", name, st.Mode().Perm(), f.mode)
		}
		if !st.ModTime().Equal(mt) {
			t.Errorf("%s: mtime %v want %v", name, st.ModTime(), mt)
		}
	}
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestOutputHasNoPlainNames(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	write(t, filepath.Join(root, "in", "secret-name.txt"), []byte("x"), 0o644, time.Now())
	out := filepath.Join(root, "out")
	if _, err := SealPaths(m, []string{filepath.Join(root, "in", "secret-name.txt")}, sealOpts(out)); err != nil {
		t.Fatal(err)
	}
	names := listDir(t, out)
	if len(names) != 1 || !hex32.MatchString(names[0]) {
		t.Fatalf("names: %v", names)
	}
	data, _ := os.ReadFile(filepath.Join(out, names[0]))
	if len(data) < 2048 {
		t.Fatalf("len %d < 2048", len(data))
	}
	vk := keys.VolumeKey(m, "cryptr/v1/alphabet")
	a := textenc.Alphabet(vk)
	var set [256]bool
	for _, c := range a {
		set[c] = true
	}
	for i, c := range data {
		if !set[c] {
			t.Fatalf("byte %d (%q) not in alphabet", i, c)
		}
	}
	if strings.Contains(string(data), "secret-name") {
		t.Fatal("plain name in output")
	}
}

func TestSameFileTwiceDiffers(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	f := filepath.Join(root, "f")
	write(t, f, []byte("same content"), 0o644, time.Now())
	o1, o2 := filepath.Join(root, "o1"), filepath.Join(root, "o2")
	if _, err := SealPaths(m, []string{f}, sealOpts(o1)); err != nil {
		t.Fatal(err)
	}
	if _, err := SealPaths(m, []string{f}, sealOpts(o2)); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(filepath.Join(o1, listDir(t, o1)[0]))
	b, _ := os.ReadFile(filepath.Join(o2, listDir(t, o2)[0]))
	if bytes.Equal(a, b) {
		t.Fatal("identical outputs")
	}
}

func TestRemoveOriginal(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	d := filepath.Join(root, "d")
	f := filepath.Join(d, "f")
	write(t, f, []byte("data"), 0o644, time.Now())
	o := sealOpts(filepath.Join(root, "out"))
	o.RemoveOriginal = true
	if _, err := SealPaths(m, []string{d}, o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("original still there: %v", err)
	}
	if _, err := os.Stat(d); err != nil {
		t.Fatal("directory must remain")
	}
	// failure: original kept (unreadable output dir is hard; use a missing input mid-way)
	g := filepath.Join(root, "g")
	write(t, g, []byte("data"), 0o644, time.Now())
	o.OutDir = filepath.Join(root, "file-as-dir")
	os.WriteFile(o.OutDir, []byte("x"), 0o600)
	if _, err := SealPaths(m, []string{g}, o); err == nil {
		t.Fatal("expected error")
	}
	if _, err := os.Stat(g); err != nil {
		t.Fatal("original must be kept on failure")
	}
}

func TestVerifyMismatchKeepsOriginal(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	f := filepath.Join(root, "f")
	write(t, f, []byte("data"), 0o644, time.Now())
	out := filepath.Join(root, "out")
	if _, err := SealPaths(m, []string{f}, sealOpts(out)); err != nil {
		t.Fatal(err)
	}
	sealedPath := filepath.Join(out, listDir(t, out)[0])
	var sum [32]byte
	if err := verifySealed(context.Background(), sealedPath, m, sum, 4); err == nil {
		t.Fatal("expected hash mismatch error")
	}
}

func TestFailedWriteLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	boom := errors.New("disk full")
	err := writeAtomic(dir, "final", func(w io.Writer) error {
		w.Write([]byte("partial"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if l := listDir(t, dir); len(l) != 0 {
		t.Fatalf("leftovers: %v", l)
	}
	// success path
	if err := writeAtomic(dir, "final", func(w io.Writer) error {
		_, err := w.Write([]byte("ok"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if l := listDir(t, dir); len(l) != 1 || l[0] != "final" {
		t.Fatalf("got %v", l)
	}
}

func sealOne(t *testing.T, m *[32]byte, root, name string, data []byte) string {
	t.Helper()
	f := filepath.Join(root, "in", name)
	write(t, f, data, 0o644, time.Now())
	out := filepath.Join(root, "sealed")
	if _, err := SealPaths(m, []string{f}, sealOpts(out)); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestWrongKeyLeavesNothing(t *testing.T) {
	root := t.TempDir()
	sealed := sealOne(t, testMaster(t), root, "f", bytes.Repeat([]byte("z"), 100000))
	out := filepath.Join(root, "out")
	if _, err := OpenPaths(testMaster(t), []string{sealed}, OpenOptions{OutDir: out}); err == nil {
		t.Fatal("expected error")
	}
	assertEmptyTree(t, out)
}

func assertEmptyTree(t *testing.T, dir string) {
	t.Helper()
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			t.Errorf("leftover file %s", p)
		}
		return nil
	})
}

func TestCorruptedSealedFile(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	sealed := sealOne(t, m, root, "f", bytes.Repeat([]byte("q"), 150000))
	sp := filepath.Join(sealed, listDir(t, sealed)[0])
	data, _ := os.ReadFile(sp)
	a := textenc.Alphabet(keys.VolumeKey(m, "cryptr/v1/alphabet"))
	i := len(data) / 2
	if data[i] == a[0] {
		data[i] = a[1]
	} else {
		data[i] = a[0]
	}
	os.WriteFile(sp, data, 0o600)
	out := filepath.Join(root, "out")
	if _, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out}); err == nil {
		t.Fatal("expected error")
	}
	assertEmptyTree(t, out)
	for _, n := range listDir(t, out) {
		t.Errorf("leftover %s", n)
	}
}

func TestOpenRefusesExisting(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	sealed := sealOne(t, m, root, "f", []byte("new"))
	out := filepath.Join(root, "out")
	write(t, filepath.Join(out, "f"), []byte("old"), 0o644, time.Now())
	if _, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out}); err == nil {
		t.Fatal("expected refusal")
	}
	if b, _ := os.ReadFile(filepath.Join(out, "f")); string(b) != "old" {
		t.Fatal("existing file touched")
	}
	if l := listDir(t, out); len(l) != 1 {
		t.Fatalf("leftovers %v", l)
	}
	if n, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out, Force: true}); err != nil || n != 1 {
		t.Fatalf("force: %d %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "f")); string(b) != "new" {
		t.Fatal("not overwritten")
	}
}

func TestRejectsUnsafeNames(t *testing.T) {
	m := testMaster(t)
	vk := keys.VolumeKey(m, "cryptr/v1/alphabet")
	a := textenc.Alphabet(vk)
	for _, name := range []string{"../x", "/abs", "a/../../b", "", "a\x00b", ".", ".."} {
		root := t.TempDir()
		sealed := filepath.Join(root, "sealed")
		os.MkdirAll(sealed, 0o755)
		fh, _ := os.Create(filepath.Join(sealed, "f"))
		enc := textenc.NewEncoder(fh, &a)
		meta := stream.Meta{Name: name, Mode: 0o644, ModTime: time.Now(), Size: 3}
		if err := stream.Seal(enc, m, meta, strings.NewReader("abc"), stream.Plan(3, len(name), 2048, false), custom.Fast); err != nil {
			t.Fatal(err)
		}
		enc.Close()
		fh.Close()
		out := filepath.Join(root, "work", "out")
		_, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out})
		if err == nil {
			t.Errorf("name %q accepted", name)
		}
		assertEmptyTree(t, filepath.Join(root, "work"))
		if _, e := os.Stat(filepath.Join(root, "x")); e == nil {
			t.Errorf("name %q escaped", name)
		}
		if _, e := os.Stat(filepath.Join(root, "work", "x")); e == nil {
			t.Errorf("name %q escaped", name)
		}
		if _, e := os.Stat(filepath.Join(root, "work", "b")); e == nil {
			t.Errorf("name %q escaped", name)
		}
	}
}

func TestSkipsSymlinks(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	d := filepath.Join(root, "d")
	write(t, filepath.Join(d, "real"), []byte("x"), 0o644, time.Now())
	os.Symlink(filepath.Join(d, "real"), filepath.Join(d, "link"))
	var log bytes.Buffer
	o := sealOpts(filepath.Join(root, "out"))
	o.Log = &log
	n, err := SealPaths(m, []string{d}, o)
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if !strings.Contains(log.String(), "link") {
		t.Fatalf("no skip log: %q", log.String())
	}
}

func TestMinCharsHonoured(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	f := filepath.Join(root, "f")
	write(t, f, []byte("x"), 0o644, time.Now())
	o := sealOpts(filepath.Join(root, "out"))
	o.MinChars = 10000
	if _, err := SealPaths(m, []string{f}, o); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(o.OutDir, listDir(t, o.OutDir)[0]))
	if st.Size() < 10000 {
		t.Fatalf("size %d", st.Size())
	}
	o.MinChars = 1<<40 + 1
	if _, err := SealPaths(m, []string{f}, o); err == nil {
		t.Fatal("expected overflow guard error")
	}
}
