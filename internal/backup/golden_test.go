package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestGoldenSealedFile freezes format v2 of sealed files end to end (text
// alphabet, stream layout, chunks, custom layer): testdata/golden-v2.sealed,
// sealed once under the fixed master key 00 01 .. 1f, must keep opening to
// the same file, name, mode and time. If this test fails, existing backups
// no longer open: do not replace the file; add a new format version instead.
func TestGoldenSealedFile(t *testing.T) {
	var m [32]byte
	for i := range m {
		m[i] = byte(i)
	}
	out := filepath.Join(t.TempDir(), "out")
	n, err := OpenPaths(&m, []string{filepath.Join("testdata", "golden-v2.sealed")}, OpenOptions{OutDir: out})
	if err != nil || n != 1 {
		t.Fatalf("open: n=%d err=%v", n, err)
	}
	p := filepath.Join(out, "golden", "hello.txt")
	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 70000) // two chunks
	for i := range want {
		want[i] = byte(i*31 + 7)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("golden sealed file opens to different content")
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 || !st.ModTime().Equal(time.Date(2026, 12, 4, 12, 0, 0, 123456789, time.UTC)) {
		t.Fatalf("mode %v, mtime %v", st.Mode().Perm(), st.ModTime())
	}
}
