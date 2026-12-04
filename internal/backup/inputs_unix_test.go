//go:build unix

package backup

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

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
