//go:build linux

package livefs

import (
	"bytes"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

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
