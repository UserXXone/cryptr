package livefs

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func testNames(b byte) *Names {
	var m [32]byte
	for i := range m {
		m[i] = b
	}
	return NewNames(&m)
}

func TestNamesRoundTrip(t *testing.T) {
	n := testNames(1)
	iv := [16]byte{1, 2, 3}
	for _, name := range []string{"héllo wörld ✓", "a", strings.Repeat("x", 175)} {
		enc, err := n.Encrypt(iv, name)
		if err != nil {
			t.Fatal(err)
		}
		if len(name) == 1 && len(enc) != 23 {
			t.Fatalf("1-byte name enc len %d", len(enc))
		}
		if len(name) == 175 && len(enc) != 255 {
			t.Fatalf("175-byte name enc len %d", len(enc))
		}
		if len(enc) == len(n.DirIVName()) {
			t.Fatal("encrypted name collides in length with DirIVName")
		}
		got, err := n.Decrypt(iv, enc)
		if err != nil || got != name {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	if len(n.DirIVName()) != 16 {
		t.Fatal("DirIVName length")
	}
}

func TestNamesDeterministicAndIVDependent(t *testing.T) {
	n := testNames(1)
	a, _ := n.Encrypt([16]byte{1}, "file")
	b, _ := n.Encrypt([16]byte{1}, "file")
	c, _ := n.Encrypt([16]byte{2}, "file")
	if a != b || a == c {
		t.Fatal("determinism / IV dependence broken")
	}
	if _, err := n.Decrypt([16]byte{2}, a); !errors.Is(err, ErrBadName) {
		t.Fatalf("wrong iv: %v", err)
	}
}

func TestNamesInvalid(t *testing.T) {
	n := testNames(1)
	for _, name := range []string{"", ".", "..", "a/b", "a\x00b"} {
		if _, err := n.Encrypt([16]byte{}, name); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := n.Encrypt([16]byte{}, strings.Repeat("x", 176)); !errors.Is(err, syscall.ENAMETOOLONG) {
		t.Fatalf("176: %v", err)
	}
}

func TestNamesDecryptBad(t *testing.T) {
	n := testNames(1)
	iv := [16]byte{}
	enc, _ := n.Encrypt(iv, "hello")
	tam := []byte(enc)
	if tam[len(tam)-1] == 'A' {
		tam[len(tam)-1] = 'B'
	} else {
		tam[len(tam)-1] = 'A'
	}
	for _, s := range []string{string(tam), "!!!notbase64", "AAAAAAAAAAAAAAAAAAAAAA", ""} {
		if _, err := n.Decrypt(iv, s); !errors.Is(err, ErrBadName) {
			t.Errorf("%q: %v", s, err)
		}
	}
	// Decodes to < 17 bytes (16 raw bytes -> 22 chars).
	if _, err := n.Decrypt(iv, strings.Repeat("A", 22)); !errors.Is(err, ErrBadName) {
		t.Fatal("short")
	}
}

func TestDirIV(t *testing.T) {
	n := testNames(1)
	for _, extra := range [][]byte{{}, {2}} {
		dir := t.TempDir()
		if err := n.CreateDirIV(dir, extra); err != nil {
			t.Fatal(err)
		}
		if err := n.CreateDirIV(dir, extra); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("second create: %v", err)
		}
		iv, got, err := n.ReadDirIV(dir)
		if err != nil || iv == [16]byte{} {
			t.Fatal(iv, err)
		}
		if string(got) != string(extra) {
			t.Fatalf("extra %v", got)
		}
		// A wrong key looks for a different file name; place the file there.
		w := testNames(9)
		b, _ := os.ReadFile(filepath.Join(dir, n.DirIVName()))
		os.WriteFile(filepath.Join(dir, w.DirIVName()), b, 0o600)
		if _, _, err := w.ReadDirIV(dir); !errors.Is(err, ErrWrongKey) {
			t.Fatalf("wrong key: %v", err)
		}
	}
}

func TestDirIVCorruptAndMissing(t *testing.T) {
	n := testNames(1)
	dir := t.TempDir()
	if _, _, err := n.ReadDirIV(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := n.CreateDirIV(dir, nil); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, n.DirIVName())
	b, _ := os.ReadFile(p)
	b[len(b)-1] ^= 1
	os.WriteFile(p, b, 0o600)
	if _, _, err := n.ReadDirIV(dir); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("corrupt: %v", err)
	}
	os.WriteFile(p, b[:10], 0o600)
	if _, _, err := n.ReadDirIV(dir); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("short: %v", err)
	}
}

// TestNamesDecryptRejectsAlias: changing only the unused low bits of the
// last base64 character gives a different on-disk name for the same bytes.
// It must be rejected, so that a plaintext name has exactly one on-disk name.
func TestNamesDecryptRejectsAlias(t *testing.T) {
	const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	n := testNames(1)
	iv := [16]byte{7}
	for _, name := range []string{"a", "abc"} { // 17 and 19 raw bytes: unused bits
		enc, err := n.Encrypt(iv, name)
		if err != nil {
			t.Fatal(err)
		}
		last := strings.IndexByte(b64, enc[len(enc)-1])
		alias := enc[:len(enc)-1] + string(b64[last^1])
		a, aerr := base64.RawURLEncoding.DecodeString(alias)
		b, _ := base64.RawURLEncoding.DecodeString(enc)
		if aerr != nil || !bytes.Equal(a, b) {
			t.Fatalf("%q is not a lenient alias of %q", alias, enc)
		}
		if got, err := n.Decrypt(iv, alias); !errors.Is(err, ErrBadName) {
			t.Fatalf("alias %q of %q decrypted to %q, %v; want ErrBadName", alias, enc, got, err)
		}
	}
}

// TestCreateDirIVWriteFailureLeavesNothing: a dir IV file that cannot be
// written completely (here: a 10-byte file size limit, in a child process)
// is removed again.
func TestCreateDirIVWriteFailureLeavesNothing(t *testing.T) {
	if dir := os.Getenv("CRYPTR_DIRIV_CHILD"); dir != "" {
		var saved syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &saved); err != nil {
			t.Fatal(err)
		}
		lim := saved
		lim.Cur = 10
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
			t.Fatal(err)
		}
		err := testNames(1).CreateDirIV(dir, nil)
		if serr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &saved); serr != nil {
			t.Fatal(serr)
		}
		if err == nil {
			t.Fatal("CreateDirIV under a 10-byte file size limit succeeded")
		}
		t.Log("diriv child ok")
		return
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCreateDirIVWriteFailureLeavesNothing$", "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), "CRYPTR_DIRIV_CHILD="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("diriv child ok")) {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Fatalf("partial dir IV file left: %v", es)
	}
}
