package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// countdownCtx reports cancellation from its n-th Err call on, so a test
// can interrupt an operation part-way through.
type countdownCtx struct {
	context.Context
	n atomic.Int64
}

func cancelAfter(n int64) *countdownCtx {
	c := &countdownCtx{Context: context.Background()}
	c.n.Store(n)
	return c
}

func (c *countdownCtx) Err() error {
	if c.n.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

// TestSealInterrupted: a seal cancelled at any point before it finished
// leaves no temp file and no output, and keeps the original.
func TestSealInterrupted(t *testing.T) {
	m := testMaster(t)
	data := make([]byte, 600*1024) // ten chunks
	rand.Read(data)
	for _, n := range []int64{0, 1, 2, 5} {
		root := t.TempDir()
		src := filepath.Join(root, "in", "big")
		write(t, src, data, 0o644, time.Now())
		o := sealOpts(filepath.Join(root, "out"))
		o.RemoveOriginal = true
		o.Ctx = cancelAfter(n)
		count, err := SealPaths(m, []string{filepath.Join(root, "in")}, o)
		if !errors.Is(err, context.Canceled) || count != 0 {
			t.Fatalf("cancel after %d checks: SealPaths = %d, %v; want context.Canceled", n, count, err)
		}
		if es, _ := os.ReadDir(o.OutDir); len(es) != 0 {
			t.Fatalf("cancel after %d checks: output left: %v", n, es)
		}
		if got, err := os.ReadFile(src); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("cancel after %d checks: original damaged: %v", n, err)
		}
	}
}

// TestOpenInterrupted: an open cancelled part-way leaves nothing in the
// output directory.
func TestOpenInterrupted(t *testing.T) {
	m := testMaster(t)
	root := t.TempDir()
	data := make([]byte, 600*1024)
	rand.Read(data)
	sealed := sealOne(t, m, root, "big", data)
	for _, n := range []int64{0, 1, 3, 10} {
		out := filepath.Join(t.TempDir(), "out")
		count, err := OpenPaths(m, []string{sealed}, OpenOptions{OutDir: out, Ctx: cancelAfter(n)})
		if !errors.Is(err, context.Canceled) || count != 0 {
			t.Fatalf("cancel after %d checks: OpenPaths = %d, %v; want context.Canceled", n, count, err)
		}
		assertEmptyTree(t, out)
	}
}

// TestOpenWrongKeyMessage: a sealed file under another key is reported as
// possibly a wrong key file.
func TestOpenWrongKeyMessage(t *testing.T) {
	root := t.TempDir()
	sealed := sealOne(t, testMaster(t), root, "f", []byte("data"))
	_, err := OpenPaths(testMaster(t), []string{sealed}, OpenOptions{OutDir: filepath.Join(root, "out")})
	want := "wrong key file, or the file is damaged or not a cryptr sealed file"
	if err == nil || !strings.Contains(err.Error(), "cannot decrypt ") || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v; want %q", err, want)
	}
}

// TestTempNamesNeutralAndSkipped: temp files carry a neutral prefix and are
// skipped by both seal and open.
func TestTempNamesNeutralAndSkipped(t *testing.T) {
	dir := t.TempDir()
	var name string
	_ = writeAtomic(dir, "final", func(w io.Writer) error {
		name = filepath.Base(w.(*os.File).Name())
		return errors.New("stop")
	})
	if !strings.HasPrefix(name, ".tmp-") || strings.Contains(name, "cryptr") {
		t.Fatalf("temp name %q", name)
	}

	m := testMaster(t)
	root := t.TempDir()
	in := filepath.Join(root, "in")
	write(t, filepath.Join(in, "real"), []byte("x"), 0o644, time.Now())
	write(t, filepath.Join(in, ".tmp-123456"), []byte("leftover"), 0o644, time.Now())
	out := filepath.Join(root, "sealed")
	if n, err := SealPaths(m, []string{in}, sealOpts(out)); err != nil || n != 1 {
		t.Fatalf("seal: n=%d err=%v", n, err)
	}
	write(t, filepath.Join(out, ".tmp-987654"), []byte("leftover"), 0o644, time.Now())
	if n, err := OpenPaths(m, []string{out}, OpenOptions{OutDir: filepath.Join(root, "restored")}); err != nil || n != 1 {
		t.Fatalf("open: n=%d err=%v", n, err)
	}
}
