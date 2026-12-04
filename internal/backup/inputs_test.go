package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestOutDirIsInputRoot: an output directory that is one of the input
// directories (directly or through a symlink) is an error, for seal and
// for open, not a run that silently handles 0 files.
func TestOutDirIsInputRoot(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	in := filepath.Join(root, "in")
	write(t, filepath.Join(in, "f"), []byte("data"), 0o644, time.Now())
	link := filepath.Join(root, "link")
	if err := os.Symlink(in, link); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{in, link, in + "/."} {
		n, err := SealPaths(m, []string{in}, sealOpts(out))
		if err == nil {
			t.Errorf("seal -o %s %s: n=%d, no error", out, in, n)
		}
		if l := listDir(t, in); len(l) != 1 {
			t.Errorf("seal -o %s: input directory changed: %v", out, l)
		}
	}

	sealed := sealOne(t, m, root, "g", []byte("data"))
	for _, out := range []string{sealed, filepath.Join(root, "sealed-link")} {
		os.Symlink(sealed, filepath.Join(root, "sealed-link"))
		n, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out})
		if err == nil {
			t.Errorf("open -o %s %s: n=%d, no error", out, sealed, n)
		}
		if l := listDir(t, sealed); len(l) != 1 {
			t.Errorf("open -o %s: sealed directory changed: %v", out, l)
		}
	}
}

// TestOutDirInsideInputViaSymlink: an output directory inside an input
// directory is skipped by the walk even when named through a symlink.
func TestOutDirInsideInputViaSymlink(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	in := filepath.Join(root, "in")
	for _, n := range []string{"a", "b", "c"} {
		write(t, filepath.Join(in, n), []byte(n), 0o644, time.Now())
	}
	if err := os.Symlink(in, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "link", "zz-out") // walked last
	n, err := SealPaths(m, []string{in}, sealOpts(out))
	if err != nil || n != 3 {
		t.Fatalf("seal: n=%d err=%v; want 3 files", n, err)
	}
	if l := listDir(t, out); len(l) != 3 {
		t.Fatalf("output: %v", l)
	}
}

// TestRemoveOriginalChangedDuringSeal: an original that changed (size,
// mtime or inode) between the start of sealing and its removal is kept,
// with a warning.
func TestRemoveOriginalChangedDuringSeal(t *testing.T) {
	m := testMaster(t)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, p string)
	}{
		{"size", func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.Write([]byte("more"))
			f.Close()
		}},
		{"mtime", func(t *testing.T, p string) {
			mt := time.Now().Add(time.Hour)
			if err := os.Chtimes(p, mt, mt); err != nil {
				t.Fatal(err)
			}
		}},
		{"inode", func(t *testing.T, p string) {
			st, _ := os.Stat(p)
			tmp := p + ".new"
			write(t, tmp, []byte("data"), 0o644, st.ModTime())
			if err := os.Rename(tmp, p); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			src := filepath.Join(root, "in", "f")
			write(t, src, []byte("data"), 0o644, time.Now().Add(-time.Hour))
			afterSealHook = func(sealed, original string) { tc.change(t, original) }
			defer func() { afterSealHook = nil }()
			var log bytes.Buffer
			o := sealOpts(filepath.Join(root, "out"))
			o.RemoveOriginal, o.Log = true, &log
			if n, err := SealPaths(m, []string{src}, o); err != nil || n != 1 {
				t.Fatalf("seal: n=%d err=%v", n, err)
			}
			if _, err := os.Stat(src); err != nil {
				t.Fatalf("original removed after it changed: %v", err)
			}
			if !strings.Contains(log.String(), "changed during sealing; original kept") {
				t.Fatalf("no warning: %q", log.String())
			}
		})
	}
}

// TestVerificationFailureRemovesOutput: when the sealed copy does not verify,
// it is removed and the original kept.
func TestVerificationFailureRemovesOutput(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	src := filepath.Join(root, "in", "f")
	write(t, src, bytes.Repeat([]byte("data"), 50000), 0o644, time.Now())
	afterSealHook = func(sealed, original string) {
		b, err := os.ReadFile(sealed)
		if err != nil {
			t.Fatal(err)
		}
		i := len(b) / 2
		for b[i] == b[i+1] {
			i++
		}
		b[i], b[i+1] = b[i+1], b[i] // still valid text, different bytes
		if err := os.WriteFile(sealed, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	defer func() { afterSealHook = nil }()
	o := sealOpts(filepath.Join(root, "out"))
	o.RemoveOriginal = true
	n, err := SealPaths(m, []string{src}, o)
	if err == nil || !strings.Contains(err.Error(), "verification failed") || n != 0 {
		t.Fatalf("seal = %d, %v; want a verification failure", n, err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("original removed: %v", err)
	}
	if l := listDir(t, o.OutDir); len(l) != 0 {
		t.Fatalf("unverified output kept: %v", l)
	}
}

// TestTopLevelSpecialInputFails: a symlink or special file named on the
// command line is an error (before anything is written), not a silent skip.
func TestTopLevelSpecialInputFails(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	real := filepath.Join(root, "real")
	write(t, real, []byte("x"), 0o644, time.Now())
	link := filepath.Join(root, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, special := range []string{link, fifo} {
		out := filepath.Join(t.TempDir(), "out")
		n, err := SealPaths(m, []string{real, special}, sealOpts(out))
		if err == nil || n != 0 {
			t.Errorf("seal %s: n=%d err=%v; want an error", special, n, err)
		}
		if es, _ := os.ReadDir(out); len(es) != 0 {
			t.Errorf("seal %s: output written: %v", special, es)
		}
		n, err = OpenPaths(m, []string{special}, OpenOptions{OutDir: out})
		if err == nil || n != 0 {
			t.Errorf("open %s: n=%d err=%v; want an error", special, n, err)
		}
	}
}
