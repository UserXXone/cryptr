package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// sealVersion writes data with mtime mt to src, seals it into out and
// returns the path of the new sealed file and the seal log.
func sealVersion(t *testing.T, m *[32]byte, src, out string, data []byte, mt time.Time) (string, string) {
	t.Helper()
	write(t, src, data, 0o644, mt)
	before := listDir(t, mustMkdir(t, out))
	var log bytes.Buffer
	o := sealOpts(out)
	o.Log = &log
	if n, err := SealPaths(m, []string{src}, o); err != nil || n != 1 {
		t.Fatalf("seal: n=%d err=%v", n, err)
	}
	for _, e := range listDir(t, out) {
		if !slices.Contains(before, e) {
			return filepath.Join(out, e), log.String()
		}
	}
	t.Fatal("no new sealed file")
	return "", ""
}

func mustMkdir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestRepeatedSealNewestWins: sealing a file again into the same output
// directory warns; opening restores the version with the newest mtime,
// whatever the order of the inputs, and warns about the skipped one.
func TestRepeatedSealNewestWins(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	src, out := filepath.Join(root, "in", "f.txt"), filepath.Join(root, "sealed")
	t1 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v1, log1 := sealVersion(t, m, src, out, []byte("version one"), t1)
	if strings.Contains(log1, "not empty") {
		t.Fatalf("first seal into an empty directory warned: %q", log1)
	}
	v2, log2 := sealVersion(t, m, src, out, []byte("version two, longer"), t1.Add(time.Second))
	if !strings.Contains(log2, "output directory is not empty; when opening, the newest version of each file wins") {
		t.Fatalf("second seal did not warn: %q", log2)
	}

	for _, tc := range []struct {
		name   string
		inputs []string
		force  bool
	}{
		{"directory", []string{out}, false},
		{"directory, force", []string{out}, true},
		{"newest first", []string{v2, v1}, false},
		{"oldest first", []string{v1, v2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "restored")
			var log bytes.Buffer
			n, err := OpenPaths(m, tc.inputs, OpenOptions{OutDir: dst, Force: tc.force, Log: &log})
			if err != nil || n != 1 {
				t.Fatalf("open: n=%d err=%v", n, err)
			}
			got, err := os.ReadFile(filepath.Join(dst, "f.txt"))
			if err != nil || string(got) != "version two, longer" {
				t.Fatalf("restored %q, %v; want version two", got, err)
			}
			l := log.String()
			if !strings.Contains(l, "warning") || !strings.Contains(l, v1) || strings.Contains(l, "opened "+v1) {
				t.Fatalf("log does not warn about skipping %s: %q", v1, l)
			}
		})
	}
}

// TestRepeatedSealTieFails: two sealed versions of one name with the same
// mtime cannot be ordered: open fails naming both and restores nothing.
func TestRepeatedSealTieFails(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	src, out := filepath.Join(root, "in", "f.txt"), filepath.Join(root, "sealed")
	mt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	v1, _ := sealVersion(t, m, src, out, []byte("version one"), mt)
	v2, _ := sealVersion(t, m, src, out, []byte("version two"), mt)
	// A second, unrelated file must not be restored either.
	other := filepath.Join(root, "in", "other.txt")
	write(t, other, []byte("other"), 0o644, mt)
	if _, err := SealPaths(m, []string{other}, sealOpts(out)); err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		dst := filepath.Join(t.TempDir(), "restored")
		n, err := OpenPaths(m, []string{out}, OpenOptions{OutDir: dst, Force: force})
		if err == nil {
			t.Fatalf("force=%v: open of a tie succeeded (n=%d)", force, n)
		}
		if !strings.Contains(err.Error(), v1) || !strings.Contains(err.Error(), v2) {
			t.Fatalf("force=%v: error does not name both files: %v", force, err)
		}
		if n != 0 {
			t.Fatalf("force=%v: n=%d", force, n)
		}
		assertEmptyTree(t, dst)
	}
}

// TestSealSameBaseNameFails: two inputs that would be stored under the same
// name are refused before anything is written.
func TestSealSameBaseNameFails(t *testing.T) {
	m := testMaster(t)
	for _, tc := range []struct {
		name  string
		setup func(root string) []string
	}{
		{"two files", func(root string) []string {
			write(t, filepath.Join(root, "a", "x"), []byte("a"), 0o644, time.Now())
			write(t, filepath.Join(root, "b", "x"), []byte("b"), 0o644, time.Now())
			return []string{filepath.Join(root, "a", "x"), filepath.Join(root, "b", "x")}
		}},
		{"two directories", func(root string) []string {
			write(t, filepath.Join(root, "a", "d", "f1"), []byte("a"), 0o644, time.Now())
			write(t, filepath.Join(root, "b", "d", "f2"), []byte("b"), 0o644, time.Now())
			return []string{filepath.Join(root, "a", "d"), filepath.Join(root, "b", "d")}
		}},
		{"file and directory", func(root string) []string {
			write(t, filepath.Join(root, "a", "x"), []byte("a"), 0o644, time.Now())
			write(t, filepath.Join(root, "b", "x", "f"), []byte("b"), 0o644, time.Now())
			return []string{filepath.Join(root, "a", "x"), filepath.Join(root, "b", "x")}
		}},
		{"same file twice", func(root string) []string {
			write(t, filepath.Join(root, "a", "x"), []byte("a"), 0o644, time.Now())
			return []string{filepath.Join(root, "a", "x"), filepath.Join(root, "a", "x")}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			inputs := tc.setup(root)
			out := filepath.Join(root, "sealed")
			n, err := SealPaths(m, inputs, sealOpts(out))
			if err == nil || n != 0 {
				t.Fatalf("seal = %d, %v; want an error", n, err)
			}
			if es, _ := os.ReadDir(out); len(es) != 0 {
				t.Fatalf("output written: %v", es)
			}
		})
	}
}

// TestOpenSameSealedFileTwice: naming one sealed file twice (directly and
// through its directory) restores it once.
func TestOpenSameSealedFileTwice(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	out := sealOne(t, m, root, "f", []byte("data"))
	sealed := filepath.Join(out, listDir(t, out)[0])
	dst := filepath.Join(root, "restored")
	n, err := OpenPaths(m, []string{out, sealed}, OpenOptions{OutDir: dst})
	if err != nil || n != 1 {
		t.Fatalf("open: n=%d err=%v", n, err)
	}
}

// TestOpenKeepGoing: with KeepGoing a damaged sealed file is reported and
// skipped, the others are restored, and a PartialError counts the failure.
func TestOpenKeepGoing(t *testing.T) {
	m := testMaster(t)
	src := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		write(t, filepath.Join(src, n), []byte("content of "+n), 0o644, time.Now())
	}
	sealed := filepath.Join(t.TempDir(), "sealed")
	if _, err := SealPaths(m, []string{src}, sealOpts(sealed)); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(sealed)
	bad := filepath.Join(sealed, es[1].Name())
	data, _ := os.ReadFile(bad)
	data[len(data)/2] ^= 1
	if err := os.WriteFile(bad, data, 0o644); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), "out")
	if n, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out}); err == nil || n > 2 {
		t.Fatalf("without KeepGoing: n=%d err=%v; want an error", n, err)
	}
	out = filepath.Join(t.TempDir(), "out")
	var log bytes.Buffer
	n, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out, KeepGoing: true, Log: &log})
	var pe *PartialError
	if n != 2 || !errors.As(err, &pe) || pe.Failed != 1 {
		t.Fatalf("KeepGoing: n=%d err=%v", n, err)
	}
	if !strings.Contains(log.String(), "error: ") || !strings.Contains(log.String(), es[1].Name()) {
		t.Fatalf("log does not name the damaged file: %s", log.String())
	}
}
