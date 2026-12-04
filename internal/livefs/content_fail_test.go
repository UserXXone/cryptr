//go:build linux

package livefs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
)

// limitWrites makes c's block writes behave as under a file-size limit (or a
// disk that is full past limit): the bytes below limit are written, the rest
// are not, and the write fails with EFBIG.
func limitWrites(c *Content, f *os.File, limit int64) {
	c.writeHook = func(p []byte, off int64) (int, error) {
		if off+int64(len(p)) <= limit {
			return f.WriteAt(p, off)
		}
		n, err := f.WriteAt(p[:max(0, limit-off)], off)
		if err != nil {
			return n, err
		}
		return n, syscall.EFBIG
	}
}

// failNthWrite makes the n-th block write (1-based) of c fail with EIO after
// writing the first half of its bytes when torn is set, or nothing otherwise.
// Every other write goes through. It reports whether the failure fired.
func failNthWrite(c *Content, f *os.File, n int, torn bool) (fired func() bool) {
	calls := 0
	c.writeHook = func(p []byte, off int64) (int, error) {
		calls++
		if calls != n {
			return f.WriteAt(p, off)
		}
		if !torn {
			return 0, syscall.EIO
		}
		k, err := f.WriteAt(p[:len(p)/2], off)
		if err != nil {
			return k, err
		}
		return k, syscall.EIO
	}
	return func() bool { return calls >= n }
}

// growCase is one growing operation on a file that already holds base bytes.
type growCase struct {
	name string
	base int
	op   func(c *Content) (int, error) // returns (bytes written, err)
	want func(old []byte) []byte       // content after success
}

func growWrite(off int64, p []byte) func(*Content) (int, error) {
	return func(c *Content) (int, error) { return c.WriteAt(p, off) }
}

func growTruncate(n int64) func(*Content) (int, error) {
	return func(c *Content) (int, error) { return 0, c.Truncate(n) }
}

func wantWrite(off int64, p []byte) func([]byte) []byte {
	return func(old []byte) []byte {
		out := make([]byte, max(int64(len(old)), off+int64(len(p))))
		copy(out, old)
		copy(out[off:], p)
		return out
	}
}

func wantSize(n int64) func([]byte) []byte {
	return func(old []byte) []byte {
		out := make([]byte, n)
		copy(out, old)
		return out
	}
}

// growCases are growing writes and truncates whose blocks are all either new
// or the old last block: a failure must leave the old content untouched.
func growCases(t *testing.T) []growCase {
	p8000, p5000, p6000 := randBytes(t, 8000), randBytes(t, 5000), randBytes(t, 6000)
	return []growCase{
		{"empty file, write 8000", 0, growWrite(0, p8000), wantWrite(0, p8000)},
		{"100 synced, append 8000", 100, growWrite(100, p8000), wantWrite(100, p8000)},
		{"100 synced, append 50", 100, growWrite(100, p8000[:50]), wantWrite(100, p8000[:50])},
		{"100 synced, write past EOF", 100, growWrite(50000, p5000), wantWrite(50000, p5000)},
		{"8192 synced, append 5000", 8192, growWrite(8192, p5000), wantWrite(8192, p5000)},
		{"8192 synced, write past EOF", 8192, growWrite(20000, p5000[:10]), wantWrite(20000, p5000[:10])},
		{"5000 synced, overwrite tail and grow", 5000, growWrite(4500, p6000), wantWrite(4500, p6000)},
		{"100 synced, truncate grow 20000", 100, growTruncate(20000), wantSize(20000)},
		{"8192 synced, truncate grow 9000", 8192, growTruncate(9000), wantSize(9000)},
		{"empty file, truncate grow 9000", 0, growTruncate(9000), wantSize(9000)},
	}
}

// setupBase returns a file holding base random bytes and its Content.
func setupBase(t *testing.T, m *[32]byte, base int) (*os.File, *Content, []byte) {
	t.Helper()
	f := newFile(t)
	c := openContent(t, f, m)
	old := randBytes(t, base)
	if base > 0 {
		mustWrite(t, c, old, 0)
	}
	return f, c, old
}

// checkIntact asserts that c, and a fresh Content on the same file, hold
// exactly old, and that c still works: a later append succeeds.
func checkIntact(t *testing.T, m *[32]byte, f *os.File, c *Content, old []byte) {
	t.Helper()
	checkContent(t, f, c, old)
	if got := readAll(t, openContent(t, reopenFile(t, f), m)); !bytes.Equal(got, old) {
		t.Fatalf("reopened content differs at %d", firstDiff(got, old))
	}
	c.writeHook = nil
	more := randBytes(t, 3000)
	mustWrite(t, c, more, int64(len(old)))
	checkContent(t, f, c, append(append([]byte{}, old...), more...))
}

// TestFailedGrowKeepsSyncedData: a growing write or truncate that fails
// part-way (full disk, file-size limit) must return an error and 0 bytes,
// and leave the file exactly as it was: same size, old bytes readable.
func TestFailedGrowKeepsSyncedData(t *testing.T) {
	m := testMaster(t)
	for _, tc := range growCases(t) {
		// A limit just past the old end, and one halfway to the new end.
		oldCS := CipherSize(int64(tc.base))
		newCS := CipherSize(int64(len(tc.want(make([]byte, tc.base)))))
		for _, limit := range []int64{oldCS + 1, (oldCS + newCS) / 2} {
			t.Run(fmt.Sprintf("%s/limit %d of %d", tc.name, limit, newCS), func(t *testing.T) {
				f, c, old := setupBase(t, m, tc.base)
				limitWrites(c, f, limit)
				n, err := tc.op(c)
				if err == nil {
					t.Fatal("operation past the size limit succeeded")
				}
				if !errors.Is(err, syscall.EFBIG) {
					t.Fatalf("err = %v; want EFBIG", err)
				}
				if n != 0 {
					t.Fatalf("failed write reported %d bytes; want 0", n)
				}
				checkIntact(t, m, f, c, old)
			})
		}
	}
}

// TestFailedGrowEveryStep makes each block write of a growing operation fail
// in turn (torn: half its bytes written) and checks the rollback each time.
func TestFailedGrowEveryStep(t *testing.T) {
	m := testMaster(t)
	for _, tc := range growCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			for k := 1; ; k++ {
				f, c, old := setupBase(t, m, tc.base)
				fired := failNthWrite(c, f, k, true)
				n, err := tc.op(c)
				if !fired() {
					if err != nil {
						t.Fatalf("op without failure: %v", err)
					}
					c.writeHook = nil
					checkContent(t, f, c, tc.want(old))
					if k == 1 {
						t.Fatal("operation wrote nothing")
					}
					t.Logf("checked failures at all %d block writes", k-1)
					return
				}
				if err == nil || !errors.Is(err, syscall.EIO) || n != 0 {
					t.Fatalf("write %d failing: op = %d, %v; want 0, EIO", k, n, err)
				}
				checkIntact(t, m, f, c, old)
			}
		})
	}
}

// TestFailedGrowOverInteriorBlocks: a growing write that also overwrites
// older blocks fails at each block write in turn (nothing written by the
// failing call). The size and every byte outside the write range stay as
// they were; each block inside it is wholly old or wholly new; the file
// stays readable.
func TestFailedGrowOverInteriorBlocks(t *testing.T) {
	m := testMaster(t)
	const base, off = 2*tBlock + 100, 1000
	p := randBytes(t, 4*tBlock)
	for k := 1; ; k++ {
		f, c, old := setupBase(t, m, base)
		fired := failNthWrite(c, f, k, false)
		n, err := c.WriteAt(p, off)
		if !fired() {
			if err != nil || n != len(p) {
				t.Fatalf("op without failure = %d, %v", n, err)
			}
			t.Logf("checked failures at all %d block writes", k-1)
			return
		}
		if err == nil || n != 0 {
			t.Fatalf("write %d failing: WriteAt = %d, %v; want 0 and an error", k, n, err)
		}
		got := readAll(t, openContent(t, reopenFile(t, f), m))
		if len(got) != base || rawSize(t, f) != CipherSize(base) {
			t.Fatalf("write %d failing: size %d, cipher size %d; want %d", k, len(got), rawSize(t, f), base)
		}
		if !bytes.Equal(got[:off], old[:off]) {
			t.Fatalf("write %d failing: bytes before the write range changed", k)
		}
		newer := wantWrite(off, p)(old)
		for b := 0; b < base; b += tBlock {
			e := min(b+tBlock, base)
			if !bytes.Equal(got[b:e], old[b:e]) && !bytes.Equal(got[b:e], newer[b:e]) {
				t.Fatalf("write %d failing: block at %d is neither old nor new", k, b)
			}
		}
	}
}

// TestFailedAppendRlimit runs the two reported cases under a real file-size
// limit (RLIMIT_FSIZE) in a child process: 100 or 8192 synced bytes, then an
// append that hits the limit.
func TestFailedAppendRlimit(t *testing.T) {
	if base := os.Getenv("CRYPTR_RLIMIT_CHILD"); base != "" {
		rlimitChild(t, base)
		return
	}
	for _, base := range []string{"100", "8192"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFailedAppendRlimit$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), "CRYPTR_RLIMIT_CHILD="+base)
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("rlimit child ok")) {
			t.Fatalf("base %s: child failed: %v\n%s", base, err, out)
		}
	}
}

func rlimitChild(t *testing.T, baseStr string) {
	base, err := strconv.Atoi(baseStr)
	if err != nil {
		t.Fatal(err)
	}
	m := testMaster(t)
	f, c, old := setupBase(t, m, base)

	var saved syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &saved); err != nil {
		t.Fatal(err)
	}
	lim := saved
	lim.Cur = uint64(CipherSize(int64(base)) + 2000)
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Fatal(err)
	}
	n, werr := c.WriteAt(randBytes(t, 8000), int64(base))
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &saved); err != nil {
		t.Fatal(err)
	}
	if werr == nil || !errors.Is(werr, syscall.EFBIG) || n != 0 {
		t.Fatalf("append under the limit = %d, %v; want 0, EFBIG", n, werr)
	}
	checkIntact(t, m, f, c, old)
	t.Log("rlimit child ok")
}
