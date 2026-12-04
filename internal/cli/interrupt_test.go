//go:build unix

package cli

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestSealOpenWrongKeyFile: a sealed file opened with another key file (same
// password) fails with a message that names the likely cause.
func TestSealOpenWrongKeyFile(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	k1, k2 := filepath.Join(dir, "k1"), filepath.Join(dir, "k2")
	keygen(t, k1)
	keygen(t, k2)
	src := filepath.Join(dir, "a.txt")
	os.WriteFile(src, []byte("data"), 0o644)
	sealed := filepath.Join(dir, "sealed")
	if code, _, e := run("seal", "-k", k1, "-o", sealed, src); code != 0 {
		t.Fatalf("seal: %d %s", code, e)
	}
	out := filepath.Join(dir, "out")
	code, _, e := run("open", "-k", k2, "-o", out, sealed)
	if code != 1 || !strings.Contains(e, "wrong key file") {
		t.Fatalf("open with another key file: code %d stderr %q", code, e)
	}
	if es, _ := os.ReadDir(out); len(es) != 0 {
		t.Fatalf("output left: %v", es)
	}
}

// waitForTemp signals the process once a temp file shows up in dir (seal is
// then running with its signal handler installed).
func signalWhenTemp(t *testing.T, dir string, sig syscall.Signal) <-chan bool {
	sent := make(chan bool, 1)
	go func() {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			es, _ := os.ReadDir(dir)
			for _, e := range es {
				if strings.HasPrefix(e.Name(), ".tmp-") {
					sent <- syscall.Kill(os.Getpid(), sig) == nil
					return
				}
			}
			time.Sleep(time.Millisecond)
		}
		sent <- false
	}()
	return sent
}

// TestSealInterruptedBySignal: SIGINT, SIGTERM or SIGHUP during seal removes
// the temp file, leaves no output, keeps the original and exits 1 with
// "interrupted".
func TestSealInterruptedBySignal(t *testing.T) {
	t.Setenv("CRYPTR_PASSWORD", "pw")
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	keygen(t, key)
	src := filepath.Join(dir, "big")
	data := make([]byte, 16<<20)
	rand.Read(data)
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		out := filepath.Join(dir, "sealed-"+sig.String())
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		sent := signalWhenTemp(t, out, sig)
		code, _, e := run("seal", "-k", key, "-o", out, "--remove-original", src)
		if !<-sent {
			t.Fatalf("%v: signal not sent", sig)
		}
		if code != 1 || !strings.Contains(e, "interrupted") {
			t.Fatalf("%v: code %d stderr %q", sig, code, e)
		}
		if es, _ := os.ReadDir(out); len(es) != 0 {
			t.Fatalf("%v: output left: %v", sig, es)
		}
		if st, err := os.Stat(src); err != nil || st.Size() != int64(len(data)) {
			t.Fatalf("%v: original changed: %v", sig, err)
		}
	}
}
