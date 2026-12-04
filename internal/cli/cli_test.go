package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var fastArgon = []string{"--argon-memory", "1024", "--argon-time", "1", "--argon-threads", "1"}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func keygen(t *testing.T, path string) {
	t.Helper()
	args := append([]string{"keygen", "-o", path}, fastArgon...)
	if code, _, e := run(args...); code != 0 {
		t.Fatalf("keygen exit %d: %s", code, e)
	}
}

func TestKeygenSealOpenEndToEnd(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "correct horse")
	dir := t.TempDir()
	key := filepath.Join(dir, "my.key")
	args := append([]string{"keygen", "-o", key}, fastArgon...)
	code, _, stderr := run(args...)
	if code != 0 {
		t.Fatalf("keygen exit %d: %s", code, stderr)
	}
	if !strings.Contains(stderr, "never be recovered") {
		t.Errorf("missing loss warning: %q", stderr)
	}
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", st, err)
	}
	src := filepath.Join(dir, "secret.txt")
	want := []byte(strings.Repeat("hello cryptr ", 1000))
	os.WriteFile(src, want, 0o644)
	sealed := filepath.Join(dir, "sealed")
	code, stdout, stderr := run("seal", "-k", key, "-o", sealed, "--min-length", "100", src)
	if code != 0 {
		t.Fatalf("seal exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "sealed 1 file(s)") {
		t.Errorf("stdout %q", stdout)
	}
	entries, _ := os.ReadDir(sealed)
	if len(entries) != 1 {
		t.Fatalf("sealed entries: %d", len(entries))
	}
	opened := filepath.Join(dir, "opened")
	code, stdout, stderr = run("open", "-k", key, "-o", opened, filepath.Join(sealed, entries[0].Name()))
	if code != 0 {
		t.Fatalf("open exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "opened 1 file(s)") {
		t.Errorf("stdout %q", stdout)
	}
	var got []byte
	filepath.Walk(opened, func(p string, i os.FileInfo, err error) error {
		if err == nil && !i.IsDir() {
			got, _ = os.ReadFile(p)
		}
		return nil
	})
	if !bytes.Equal(got, want) {
		t.Fatal("round trip mismatch")
	}
}

func TestPasswordFile(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	os.WriteFile(pw, []byte("filepass\n"), 0o600)
	key := filepath.Join(dir, "k")
	args := append([]string{"keygen", "-o", key, "--password-file", pw}, fastArgon...)
	if code, _, e := run(args...); code != 0 {
		t.Fatalf("keygen: %d %s", code, e)
	}
	t.Setenv("CRYPTR_PASSWORD", "filepass")
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("data"), 0o644)
	t.Setenv("CRYPTR_PASSWORD", "ignored-because-file-wins")
	if code, _, e := run("seal", "-k", key, "-o", filepath.Join(dir, "s"), "--password-file", pw, src); code != 0 {
		t.Fatalf("seal: %d %s", code, e)
	}
}

func TestWrongPasswordExit1(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	t.Setenv("CRYPTR_PASSWORD", "right")
	keygen(t, key)
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("data"), 0o644)
	t.Setenv("CRYPTR_PASSWORD", "wrong")
	code, _, e := run("seal", "-k", key, "-o", filepath.Join(dir, "s"), src)
	if code != 1 || !strings.Contains(e, "wrong password") {
		t.Fatalf("code %d stderr %q", code, e)
	}
}

func TestUsageExit2(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "x")
	cases := [][]string{
		{},
		{"bogus"},
		{"seal", "-o", "out", "file"},
		{"seal", "-k", "k", "file"},
		{"seal", "-k", "k", "-o", "out"},
		{"seal", "-k", "k", "-o", "out", "--strength", "bogus", "file"},
		{"seal", "-k", "k", "-o", "out", "--min-length", "0", "file"},
		{"open", "-o", "out", "file"},
		{"keygen"},
	}
	for _, c := range cases {
		code, _, e := run(c...)
		if code != 2 || e == "" {
			t.Errorf("%v: code %d stderr %q", c, code, e)
		}
	}
	for _, h := range []string{"help", "-h", "--help"} {
		code, o, _ := run(h)
		if code != 0 || !strings.Contains(o, "Usage") {
			t.Errorf("%s: code %d out %q", h, code, o)
		}
	}
}

func TestKeygenRefusesOverwrite(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	key := filepath.Join(t.TempDir(), "k")
	keygen(t, key)
	before, _ := os.ReadFile(key)
	args := append([]string{"keygen", "-o", key}, fastArgon...)
	code, _, e := run(args...)
	if code != 1 || e == "" {
		t.Fatalf("code %d %q", code, e)
	}
	after, _ := os.ReadFile(key)
	if !bytes.Equal(before, after) {
		t.Fatal("key file modified")
	}
}

func TestNoPasswordSource(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "")
	key := filepath.Join(t.TempDir(), "k")
	code, _, e := run("keygen", "-o", key)
	if code != 1 || !strings.Contains(e, "no password") {
		t.Fatalf("code %d %q", code, e)
	}
	if _, err := os.Stat(key); err == nil {
		t.Fatal("key file created without password")
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-v"} {
		code, out, _ := run(arg)
		if code != 0 || out != "cryptr "+Version+"\n" {
			t.Errorf("%s: exit %d, stdout %q", arg, code, out)
		}
	}
	if Version != "0.1.0-dev" {
		t.Errorf("default Version %q", Version)
	}
}

// TestQuietHidesPerFileLines: --quiet keeps the mapping from plain paths to
// sealed names out of the logs.
func TestQuietHidesPerFileLines(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	key := filepath.Join(dir, "my.key")
	keygen(t, key)
	src := filepath.Join(dir, "secret-name.txt")
	os.WriteFile(src, []byte("data"), 0o644)
	sealed := filepath.Join(dir, "sealed")
	code, stdout, stderr := run("seal", "-k", key, "-o", sealed, "--quiet", src)
	if code != 0 {
		t.Fatalf("seal exit %d: %s", code, stderr)
	}
	if strings.Contains(stderr, "secret-name") || !strings.Contains(stdout, "sealed 1 file(s)") {
		t.Fatalf("quiet seal: stdout %q stderr %q", stdout, stderr)
	}
	entries, _ := os.ReadDir(sealed)
	if len(entries) != 1 {
		t.Fatalf("sealed entries: %d", len(entries))
	}
	opened := filepath.Join(dir, "opened")
	code, stdout, stderr = run("open", "-k", key, "-o", opened, "--quiet", filepath.Join(sealed, entries[0].Name()))
	if code != 0 {
		t.Fatalf("open exit %d: %s", code, stderr)
	}
	if strings.Contains(stderr, "secret-name") || strings.Contains(stderr, entries[0].Name()) || !strings.Contains(stdout, "opened 1 file(s)") {
		t.Fatalf("quiet open: stdout %q stderr %q", stdout, stderr)
	}
	// Without --quiet the per-file line is there.
	code, _, stderr = run("seal", "-k", key, "-o", filepath.Join(dir, "sealed2"), src)
	if code != 0 || !strings.Contains(stderr, "secret-name") {
		t.Fatalf("normal seal: exit %d stderr %q", code, stderr)
	}
}
