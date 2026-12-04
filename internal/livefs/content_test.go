package livefs

import (
	"bytes"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
)

const (
	tBlock  = 4096
	tCBlock = 4096 + cascade.BlockOverhead // 4154
)

func testMaster(t *testing.T) *[32]byte {
	t.Helper()
	var m [32]byte
	if _, err := crand.Read(m[:]); err != nil {
		t.Fatal(err)
	}
	return &m
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := crand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// newFile creates an empty file opened read-write; it is closed at cleanup.
func newFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "c"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// reopenFile opens a second, independent *os.File on the same path.
func reopenFile(t *testing.T, f *os.File) *os.File {
	t.Helper()
	g, err := os.OpenFile(f.Name(), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	return g
}

func openContent(t *testing.T, f *os.File, m *[32]byte) *Content {
	t.Helper()
	c, err := OpenContent(f, m, custom.Fast)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustWrite(t *testing.T, c *Content, p []byte, off int64) {
	t.Helper()
	n, err := c.WriteAt(p, off)
	if err != nil || n != len(p) {
		t.Fatalf("WriteAt(len %d, off %d) = %d, %v", len(p), off, n, err)
	}
}

func mustTruncate(t *testing.T, c *Content, n int64) {
	t.Helper()
	if err := c.Truncate(n); err != nil {
		t.Fatalf("Truncate(%d): %v", n, err)
	}
}

func mustSize(t *testing.T, c *Content) int64 {
	t.Helper()
	n, err := c.Size()
	if err != nil {
		t.Fatalf("Size: %v", err)
	}
	return n
}

func rawSize(t *testing.T, f *os.File) int64 {
	t.Helper()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

func rawBytes(t *testing.T, f *os.File) []byte {
	t.Helper()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// readAll reads the whole plaintext through c.
func readAll(t *testing.T, c *Content) []byte {
	t.Helper()
	size := mustSize(t, c)
	buf := make([]byte, size)
	n, err := c.ReadAt(buf, 0)
	if err != nil && !(err == io.EOF && n == len(buf)) {
		t.Fatalf("ReadAt(all %d) = %d, %v", size, n, err)
	}
	if int64(n) != size {
		t.Fatalf("ReadAt(all %d) = %d bytes", size, n)
	}
	return buf
}

// checkContent asserts c holds exactly want, and the cipher file has the
// matching layout size.
func checkContent(t *testing.T, f *os.File, c *Content, want []byte) {
	t.Helper()
	if got := mustSize(t, c); got != int64(len(want)) {
		t.Fatalf("Size = %d, want %d", got, len(want))
	}
	if got, w := rawSize(t, f), CipherSize(int64(len(want))); got != w {
		t.Fatalf("cipher file size = %d, want CipherSize(%d) = %d", got, len(want), w)
	}
	if got := readAll(t, c); !bytes.Equal(got, want) {
		t.Fatalf("content mismatch (len %d): first diff at %d", len(want), firstDiff(got, want))
	}
}

func firstDiff(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return min(len(a), len(b))
	}
	return -1
}

func TestSizeMath(t *testing.T) {
	// Independent oracle: values computed by hand / outside Go.
	pairs := []struct{ plain, cipher int64 }{
		{0, 0},
		{1, 91},
		{4095, 4185},
		{4096, 4186},
		{4097, 4245},
		{8192, 8340},
		{1<<32 - 1, 4355784735},
		{1 << 32, 4355784736},
		{1<<32 + 1, 4355784795},
		{5 << 30, 5444730912},
		{5<<30 + 4095, 5444735065},
		{5<<30 + 4096, 5444735066},
	}
	for _, p := range pairs {
		if got := CipherSize(p.plain); got != p.cipher {
			t.Errorf("CipherSize(%d) = %d, want %d", p.plain, got, p.cipher)
		}
		got, err := PlainSize(p.cipher)
		if err != nil || got != p.plain {
			t.Errorf("PlainSize(%d) = %d, %v, want %d", p.cipher, got, err, p.plain)
		}
	}

	invalid := []int64{
		-1, math.MinInt64, 1, 31,
		HeaderLen,   // header only: no such state exists
		33, 32 + 58, // 1..58 bytes after the header
		32 + tCBlock + 1, 32 + tCBlock + 58,
		5444730912 + 1, 5444730912 + 58,
		4355784736 + 1, 4355784736 + 58,
	}
	for _, cs := range invalid {
		if got, err := PlainSize(cs); err == nil {
			t.Errorf("PlainSize(%d) = %d, nil; want error", cs, got)
		}
	}

	// Exhaustive near the start: every valid cipher size round-trips, and
	// the invalid ones are exactly those the layout cannot produce.
	const limit = 3*tCBlock + 300
	valid := 0
	for cs := int64(0); cs < limit; cs++ {
		ps, err := PlainSize(cs)
		if err != nil {
			continue
		}
		valid++
		if back := CipherSize(ps); back != cs {
			t.Fatalf("CipherSize(PlainSize(%d) = %d) = %d", cs, ps, back)
		}
	}
	// cs 0, then one cipher size per plaintext size 1..maxPS, where the
	// largest cs below limit is limit-1 = 32 + 3*4154 + (209 + 58).
	if want := 1 + 3*tBlock + (limit - 1 - HeaderLen - 3*tCBlock - cascade.BlockOverhead); valid != want {
		t.Fatalf("valid cipher sizes below %d: %d, want %d", limit, valid, want)
	}
	for ps := int64(0); ps <= 3*tBlock+10; ps++ {
		if got, err := PlainSize(CipherSize(ps)); err != nil || got != ps {
			t.Fatalf("PlainSize(CipherSize(%d)) = %d, %v", ps, got, err)
		}
	}

	// Around 4 GiB, 5 GiB and 1 TiB.
	for _, base := range []int64{1 << 32, 5 << 30, 1 << 40} {
		prev := int64(-1)
		for d := int64(-2 * tBlock); d <= 2*tBlock; d++ {
			ps := base + d
			cs := CipherSize(ps)
			if cs <= prev {
				t.Fatalf("CipherSize not increasing at %d", ps)
			}
			prev = cs
			if got, err := PlainSize(cs); err != nil || got != ps {
				t.Fatalf("PlainSize(CipherSize(%d)) = %d, %v", ps, got, err)
			}
		}
	}
}

// TestLargeOffsets exercises real I/O at block indices beyond 4 GiB using a
// sparse cipher file (the middle is never touched).
func TestLargeOffsets(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)
	// Two blocks: block 0 is sealed non-final, so it stays valid when the
	// file is grown externally (block 1, sealed final, does not).
	first := randBytes(t, 2*tBlock)
	mustWrite(t, c, first, 0)

	big := int64(5 << 30)
	if err := f.Truncate(CipherSize(big)); err != nil { // sparse
		t.Fatal(err)
	}
	if got := mustSize(t, c); got != big {
		t.Fatalf("Size after external grow = %d, want %d", got, big)
	}
	// Make the (sparse) last block valid and final, so appending past it can
	// re-seal it as non-final.
	prev := randBytes(t, tBlock)
	mustWrite(t, c, prev, big-tBlock)

	payload := randBytes(t, tBlock+100)
	mustWrite(t, c, payload, big)
	if got := mustSize(t, c); got != big+int64(len(payload)) {
		t.Fatalf("Size = %d", got)
	}
	got := make([]byte, len(payload))
	if n, err := c.ReadAt(got, big); err != nil || n != len(payload) || !bytes.Equal(got, payload) {
		t.Fatalf("ReadAt(big) = %d, %v, equal=%v", n, err, bytes.Equal(got, payload))
	}

	mustTruncate(t, c, big+50) // mid-block shrink at a block index > 1<<20
	if rawSize(t, f) != CipherSize(big+50) {
		t.Fatalf("cipher size %d, want %d", rawSize(t, f), CipherSize(big+50))
	}
	mustWrite(t, c, payload[:10], big+4000) // past EOF inside the same block
	want := make([]byte, 4010)
	copy(want, payload[:50])
	copy(want[4000:], payload[:10])
	got = make([]byte, 5000)
	n, err := c.ReadAt(got, big)
	if err != io.EOF || n != len(want) || !bytes.Equal(got[:n], want) {
		t.Fatalf("ReadAt after truncate+write = %d, %v, equal=%v", n, err, bytes.Equal(got[:n], want))
	}

	// A fresh Content on a fresh handle sees the same data.
	c2 := openContent(t, reopenFile(t, f), m)
	got = make([]byte, len(want))
	if n, err := c2.ReadAt(got, big); err != nil || n != len(want) || !bytes.Equal(got, want) {
		t.Fatalf("reopened ReadAt = %d, %v", n, err)
	}
	got = make([]byte, tBlock)
	if n, err := c2.ReadAt(got, 0); err != nil || n != tBlock || !bytes.Equal(got, first[:tBlock]) {
		t.Fatalf("ReadAt(0) = %d, %v", n, err)
	}
	if n, err := c2.ReadAt(got, big-tBlock); err != nil || n != tBlock || !bytes.Equal(got, prev) {
		t.Fatalf("ReadAt(big-4096) = %d, %v", n, err)
	}
	one := make([]byte, 1)
	// The sparse (all-zero) middle is not a valid block.
	if _, err := c2.ReadAt(one, 1<<32); !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("ReadAt(sparse hole) err = %v, want ErrAuth", err)
	}
}

func TestWritePastEOFZeroFill(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)

	// Empty writes never create the header or extend the file.
	if n, err := c.WriteAt(nil, 100); err != nil || n != 0 {
		t.Fatalf("WriteAt(nil, 100) = %d, %v", n, err)
	}
	if rawSize(t, f) != 0 || mustSize(t, c) != 0 {
		t.Fatalf("empty write changed the file: raw %d", rawSize(t, f))
	}

	var model []byte
	put := func(p []byte, off int64) {
		t.Helper()
		mustWrite(t, c, p, off)
		if end := int(off) + len(p); end > len(model) {
			model = append(model, make([]byte, end-len(model))...)
		}
		copy(model[off:], p)
		if got := mustSize(t, c); got != int64(len(model)) {
			t.Fatalf("Size = %d, want %d", got, len(model))
		}
		if got := rawSize(t, f); got != CipherSize(int64(len(model))) {
			t.Fatalf("cipher size = %d, want %d", got, CipherSize(int64(len(model))))
		}
	}

	put([]byte("abc"), 10000) // empty file -> gap of 2 full blocks + partial
	checkContent(t, f, c, model)
	put([]byte("xyz"), 10010) // gap inside the last block
	checkContent(t, f, c, model)
	put([]byte("q"), 3*tBlock) // gap to exactly a block boundary
	checkContent(t, f, c, model)
	put(randBytes(t, 5000), 2<<20+123)        // 2 MiB gap: more than one zero-fill step
	put(randBytes(t, 100), int64(len(model))) // append exactly at EOF
	checkContent(t, f, c, model)

	// A new Content on a new handle sees the same plaintext.
	c2 := openContent(t, reopenFile(t, f), m)
	if got := readAll(t, c2); !bytes.Equal(got, model) {
		t.Fatalf("reopened content differs at %d", firstDiff(got, model))
	}
}

func TestTruncateMidBlock(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)

	data := randBytes(t, 10000)
	mustWrite(t, c, data, 0)

	mustTruncate(t, c, 5000) // shrink mid-block
	checkContent(t, f, c, data[:5000])

	mustTruncate(t, c, 4096) // shrink to a block boundary
	checkContent(t, f, c, data[:4096])

	mustTruncate(t, c, 4096+10) // grow mid-block
	want := append(append([]byte{}, data[:4096]...), make([]byte, 10)...)
	checkContent(t, f, c, want)

	mustTruncate(t, c, 9000) // grow across a block boundary
	want = append(want, make([]byte, 9000-len(want))...)
	checkContent(t, f, c, want)

	mustTruncate(t, c, 9000) // no-op
	checkContent(t, f, c, want)

	mustTruncate(t, c, 100) // shrink several blocks to mid-block
	checkContent(t, f, c, want[:100])

	if err := c.Truncate(-1); err == nil {
		t.Fatal("Truncate(-1) succeeded")
	}

	// Truncate(0) removes the header; the next write draws a new fileID.
	oldHeader := rawBytes(t, f)[:HeaderLen]
	mustTruncate(t, c, 0)
	if rawSize(t, f) != 0 {
		t.Fatalf("cipher size after Truncate(0) = %d, want 0", rawSize(t, f))
	}
	if n, err := c.ReadAt(make([]byte, 4), 0); n != 0 || err != io.EOF {
		t.Fatalf("ReadAt on empty = %d, %v", n, err)
	}
	mustWrite(t, c, []byte("q"), 0)
	checkContent(t, f, c, []byte("q"))
	if bytes.Equal(rawBytes(t, f)[:HeaderLen], oldHeader) {
		t.Fatal("fileID reused after Truncate(0)")
	}

	// Truncate-grow on an empty file writes the header too.
	g := newFile(t)
	cg := openContent(t, g, m)
	mustTruncate(t, cg, 0) // empty -> empty: nothing written
	if rawSize(t, g) != 0 {
		t.Fatal("Truncate(0) on empty file wrote something")
	}
	mustTruncate(t, cg, 5000)
	checkContent(t, g, cg, make([]byte, 5000))
	c3 := openContent(t, reopenFile(t, g), m)
	if got := readAll(t, c3); !bytes.Equal(got, make([]byte, 5000)) {
		t.Fatal("reopened truncate-grown file is not all zeros")
	}
}

func TestReadAtSemantics(t *testing.T) {
	f := newFile(t)
	c := openContent(t, f, testMaster(t))

	if n, err := c.ReadAt(make([]byte, 1), 0); n != 0 || err != io.EOF {
		t.Fatalf("ReadAt on empty file = %d, %v", n, err)
	}
	data := randBytes(t, 5000)
	mustWrite(t, c, data, 0)

	buf := make([]byte, 100)
	if n, err := c.ReadAt(buf, 4950); n != 50 || err != io.EOF || !bytes.Equal(buf[:50], data[4950:]) {
		t.Fatalf("short ReadAt = %d, %v", n, err)
	}
	if n, err := c.ReadAt(buf, 4900); n != 100 || err != nil || !bytes.Equal(buf, data[4900:]) {
		t.Fatalf("ReadAt ending exactly at EOF = %d, %v", n, err)
	}
	for _, off := range []int64{5000, 5001, 1 << 40} {
		if n, err := c.ReadAt(buf, off); n != 0 || err != io.EOF {
			t.Fatalf("ReadAt(off %d) = %d, %v, want 0, EOF", off, n, err)
		}
	}
	if _, err := c.ReadAt(buf, -1); err == nil || err == io.EOF {
		t.Fatalf("ReadAt(-1) err = %v", err)
	}
	if _, err := c.WriteAt(buf, -1); err == nil {
		t.Fatal("WriteAt(-1) succeeded")
	}
	// Sizes whose cipher size would overflow int64 are refused, not wrapped.
	if _, err := c.WriteAt(buf, math.MaxInt64-10); err == nil {
		t.Fatal("WriteAt near MaxInt64 succeeded")
	}
	if err := c.Truncate(math.MaxInt64); err == nil {
		t.Fatal("Truncate(MaxInt64) succeeded")
	}
	checkContent(t, f, c, data)
}

func TestOpenContentErrors(t *testing.T) {
	m := testMaster(t)
	// Sizes no cipher file can have open as damaged files with nothing
	// readable: one byte that fails to read, and only truncating to zero
	// is allowed.
	for _, size := range []int{1, 31, HeaderLen, 33, 32 + 58} {
		f := newFile(t)
		if _, err := f.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		c, err := OpenContent(f, m, custom.Fast)
		if err != nil {
			t.Fatalf("OpenContent on %d-byte file: %v", size, err)
		}
		if d, err := c.Damaged(); !d || err != nil {
			t.Errorf("%d bytes: Damaged = %v, %v", size, d, err)
		}
		if n, err := c.Size(); n != 1 || err != nil {
			t.Errorf("%d bytes: Size = %d, %v; want 1", size, n, err)
		}
		if n, err := c.ReadAt(make([]byte, 10), 0); n != 0 || !errors.Is(err, cascade.ErrAuth) || !errors.Is(err, syscall.EIO) {
			t.Errorf("%d bytes: ReadAt = %d, %v", size, n, err)
		}
		if _, err := c.WriteAt([]byte("x"), 0); !errors.Is(err, ErrDamaged) {
			t.Errorf("%d bytes: WriteAt = %v, want ErrDamaged", size, err)
		}
		if err := c.Truncate(5); !errors.Is(err, ErrDamaged) {
			t.Errorf("%d bytes: Truncate(5) = %v, want ErrDamaged", size, err)
		}
		if err := c.Truncate(0); err != nil {
			t.Fatalf("%d bytes: Truncate(0): %v", size, err)
		}
		if d, _ := c.Damaged(); d {
			t.Errorf("%d bytes: still damaged after Truncate(0)", size)
		}
		mustWrite(t, c, []byte("usable again"), 0)
		checkContent(t, f, c, []byte("usable again"))
	}
	f := newFile(t)
	if _, err := OpenContent(f, m, custom.Strength(200)); err == nil {
		t.Error("OpenContent with invalid strength succeeded")
	}
	if _, err := OpenContent(f, nil, custom.Fast); err == nil {
		t.Error("OpenContent with nil master succeeded")
	}
	if _, err := OpenContent(nil, m, custom.Fast); err == nil {
		t.Error("OpenContent with nil file succeeded")
	}
	// Opening never writes: an empty file stays empty.
	for _, s := range []custom.Strength{custom.Fast, custom.Medium, custom.Ultra} {
		if _, err := OpenContent(f, m, s); err != nil {
			t.Fatalf("OpenContent(%v): %v", s, err)
		}
	}
	if rawSize(t, f) != 0 {
		t.Fatal("OpenContent wrote to an empty file")
	}
}

func TestTamperedBlockReadFails(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)
	data := randBytes(t, 3*tBlock+500)
	mustWrite(t, c, data, 0)

	pos := int64(HeaderLen + tCBlock + 1000) // inside block 1
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, pos); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x01
	if _, err := f.WriteAt(b, pos); err != nil {
		t.Fatal(err)
	}

	if _, err := c.ReadAt(make([]byte, 10), tBlock+5); !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("ReadAt tampered block err = %v, want ErrAuth", err)
	}
	// Untouched blocks still read fine.
	for _, off := range []int64{0, 2 * tBlock} {
		got := make([]byte, tBlock)
		if n, err := c.ReadAt(got, off); err != nil || !bytes.Equal(got[:n], data[off:off+int64(n)]) {
			t.Fatalf("ReadAt(%d) = %d, %v", off, n, err)
		}
	}
	// A read spanning the bad block fails and returns no bytes from it.
	got := make([]byte, 3*tBlock)
	n, err := c.ReadAt(got, 0)
	if !errors.Is(err, cascade.ErrAuth) || n > tBlock || !bytes.Equal(got[:n], data[:n]) {
		t.Fatalf("spanning ReadAt = %d, %v", n, err)
	}
	// A partial write into the bad block (read-modify-write) fails and
	// changes nothing on disk.
	before := rawBytes(t, f)
	if _, err := c.WriteAt([]byte{9}, tBlock+7); !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("RMW into tampered block err = %v, want ErrAuth", err)
	}
	if !bytes.Equal(before, rawBytes(t, f)) {
		t.Fatal("failed RMW modified the cipher file")
	}

	// Wrong master key: every block fails.
	cw := openContent(t, reopenFile(t, f), testMaster(t))
	if _, err := cw.ReadAt(make([]byte, 10), 0); !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("wrong-key ReadAt err = %v, want ErrAuth", err)
	}

	// Every single-byte flip anywhere in a small file (header included)
	// makes the read fail; it never returns bytes.
	g := newFile(t)
	cg := openContent(t, g, m)
	small := randBytes(t, 100)
	mustWrite(t, cg, small, 0)
	clean := rawBytes(t, g)
	for i := range clean {
		bad := append([]byte{}, clean...)
		bad[i] ^= 0x80
		h := newFile(t)
		if _, err := h.Write(bad); err != nil {
			t.Fatal(err)
		}
		ch, err := OpenContent(h, m, custom.Fast)
		if err != nil {
			t.Fatalf("flip %d: OpenContent: %v", i, err)
		}
		if n, err := ch.ReadAt(make([]byte, 100), 0); !errors.Is(err, cascade.ErrAuth) || n != 0 {
			t.Fatalf("flip %d: ReadAt = %d, %v, want 0, ErrAuth", i, n, err)
		}
	}
	// Every truncation of the cipher file is rejected: either the size is
	// invalid (1..90 bytes, header-only included) or the shortened last
	// block fails to authenticate.
	for cut := 1; cut < len(clean); cut++ {
		failsToRead(t, m, clean[:len(clean)-cut], fmt.Sprintf("cut %d", cut))
	}
}

func TestBlockSwapFails(t *testing.T) {
	m := testMaster(t)
	f := newFile(t)
	c := openContent(t, f, m)
	data := randBytes(t, 3*tBlock)
	mustWrite(t, c, data, 0)

	raw := rawBytes(t, f)
	b0 := append([]byte{}, raw[HeaderLen:HeaderLen+tCBlock]...)
	b1 := append([]byte{}, raw[HeaderLen+tCBlock:HeaderLen+2*tCBlock]...)
	if _, err := f.WriteAt(b1, HeaderLen); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(b0, HeaderLen+tCBlock); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int64{0, tBlock} {
		if _, err := c.ReadAt(make([]byte, 10), off); !errors.Is(err, cascade.ErrAuth) {
			t.Fatalf("swapped block at %d: err = %v, want ErrAuth", off, err)
		}
	}
	got := make([]byte, tBlock)
	if _, err := c.ReadAt(got, 2*tBlock); err != nil || !bytes.Equal(got, data[2*tBlock:]) {
		t.Fatalf("unswapped block 2: %v", err)
	}

	// Same index, same key, other file: rejected (AAD binds the fileID).
	g := newFile(t)
	cg := openContent(t, g, m)
	mustWrite(t, cg, data, 0)
	other := rawBytes(t, g)
	if _, err := f.WriteAt(other[HeaderLen+2*tCBlock:], HeaderLen+2*tCBlock); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadAt(got, 2*tBlock); !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("block from another file: err = %v, want ErrAuth", err)
	}
}

// failsToRead asserts that the cipher bytes raw do not open as a readable
// file: OpenContent, Size or a full ReadAt must fail, and a ReadAt failure
// must be an authentication error, never io.EOF.
func failsToRead(t *testing.T, m *[32]byte, raw []byte, what string) {
	t.Helper()
	h := newFile(t)
	if _, err := h.Write(raw); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContent(h, m, custom.Fast)
	if err != nil {
		return
	}
	size, err := c.Size()
	if err != nil {
		return
	}
	n, err := c.ReadAt(make([]byte, size), 0)
	if err == nil || errors.Is(err, io.EOF) || !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("%s: ReadAt(all %d) = %d, %v; want ErrAuth", what, size, n, err)
	}
}

// TestBlockBoundaryTruncationDetected cuts valid cipher files at every block
// boundary (header-only included): the result must never read as a shorter
// valid file.
func TestBlockBoundaryTruncationDetected(t *testing.T) {
	m := testMaster(t)
	for _, size := range []int{tBlock, 3 * tBlock, 3*tBlock + 500} {
		f := newFile(t)
		c := openContent(t, f, m)
		mustWrite(t, c, randBytes(t, size), 0)
		raw := rawBytes(t, f)
		blocks := (size + tBlock - 1) / tBlock
		for k := 0; k < blocks; k++ {
			failsToRead(t, m, raw[:HeaderLen+k*tCBlock], fmt.Sprintf("size %d cut at block %d", size, k))
		}
		// Same through the live Content after an external cut.
		if err := f.Truncate(HeaderLen + int64(blocks-1)*tCBlock); err != nil {
			t.Fatal(err)
		}
		if blocks == 1 {
			if d, _ := c.Damaged(); !d {
				t.Fatalf("size %d: header-only file not damaged", size)
			}
			if _, err := c.ReadAt(make([]byte, 1), 0); !errors.Is(err, cascade.ErrAuth) {
				t.Fatalf("size %d: header-only file read: %v", size, err)
			}
			continue
		}
		n, err := c.ReadAt(make([]byte, size), 0)
		if !errors.Is(err, cascade.ErrAuth) || errors.Is(err, io.EOF) {
			t.Fatalf("size %d: ReadAt after external cut = %d, %v; want ErrAuth", size, n, err)
		}
	}
}

// TestAppendThenCutBackFails grows a file in each possible way, then cuts
// the cipher file back to its old length: the old last block must no longer
// be accepted as final.
func TestAppendThenCutBackFails(t *testing.T) {
	m := testMaster(t)
	cases := []struct {
		name string
		base int
		grow func(t *testing.T, c *Content)
	}{
		{"append at boundary", tBlock, func(t *testing.T, c *Content) { mustWrite(t, c, randBytes(t, 100), tBlock) }},
		{"append 2 blocks at boundary", 2 * tBlock, func(t *testing.T, c *Content) { mustWrite(t, c, randBytes(t, 2*tBlock), 2*tBlock) }},
		{"write past EOF", 2 * tBlock, func(t *testing.T, c *Content) { mustWrite(t, c, []byte("x"), 20000) }},
		{"truncate grow", tBlock, func(t *testing.T, c *Content) { mustTruncate(t, c, 10000) }},
		{"extend partial block", 5000, func(t *testing.T, c *Content) { mustWrite(t, c, randBytes(t, 5000), 5000) }},
	}
	for _, tc := range cases {
		f := newFile(t)
		c := openContent(t, f, m)
		mustWrite(t, c, randBytes(t, tc.base), 0)
		old := rawSize(t, f)
		tc.grow(t, c)
		raw := rawBytes(t, f)
		if int64(len(raw)) <= old {
			t.Fatalf("%s: file did not grow", tc.name)
		}
		failsToRead(t, m, raw[:old], tc.name)
	}
}

// TestShrinkToBoundaryThenRead: a shrink to a block boundary re-seals the new
// last block as final, so the file reads back (and can grow again).
func TestShrinkToBoundaryThenRead(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)
	data := randBytes(t, 3*tBlock+500)
	mustWrite(t, c, data, 0)

	for _, n := range []int{3 * tBlock, 2 * tBlock, tBlock} {
		mustTruncate(t, c, int64(n))
		checkContent(t, f, c, data[:n])
		if got := readAll(t, openContent(t, reopenFile(t, f), m)); !bytes.Equal(got, data[:n]) {
			t.Fatalf("reopened after Truncate(%d): differs at %d", n, firstDiff(got, data[:n]))
		}
	}
	mustWrite(t, c, data[tBlock:2*tBlock], tBlock) // grow again from the boundary
	checkContent(t, f, c, data[:2*tBlock])
}

// TestShortCipherReadIsNotEOF: if the cipher file is shorter than its Stat
// size implied (changed underneath us), a block read must fail with an
// authentication error, not something a caller could take for io.EOF.
func TestShortCipherReadIsNotEOF(t *testing.T) {
	f := newFile(t)
	c := openContent(t, f, testMaster(t))
	mustWrite(t, c, randBytes(t, 100), 0)

	c.mu.Lock()
	defer c.mu.Unlock()
	// Ask for a full 4096-byte block where only 100 bytes exist.
	_, err := c.readBlock(0, tBlock)
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short block read err = %v; must be non-nil and not EOF", err)
	}
	if !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("short block read err = %v; want ErrAuth", err)
	}
}

func TestNoFixedSignature(t *testing.T) {
	m := testMaster(t)
	data := randBytes(t, 3*tBlock+77)
	var raws [2][]byte
	for i := range raws {
		f := newFile(t)
		mustWrite(t, openContent(t, f, m), data, 0)
		raws[i] = rawBytes(t, f)
	}
	a, b := raws[0], raws[1]
	if len(a) != len(b) {
		t.Fatalf("lengths %d vs %d", len(a), len(b))
	}
	run := 0
	for i := range a {
		if a[i] == b[i] {
			run++
			if run >= 4 {
				t.Fatalf("identical 4-byte run ending at offset %d", i)
			}
		} else {
			run = 0
		}
	}
}

// TestModelRandomOps compares Content against an in-memory []byte across
// 2000 random operations, then reopens the file.
func TestModelRandomOps(t *testing.T) {
	f := newFile(t)
	m := testMaster(t)
	c := openContent(t, f, m)
	rng := rand.New(rand.NewSource(20261204))

	// pick returns a random value in [0, limit], biased towards block edges.
	pick := func(limit int64) int64 {
		switch rng.Intn(4) {
		case 0:
			v := int64(rng.Intn(int(limit/tBlock)+1))*tBlock + int64(rng.Intn(3)-1)
			return max(0, min(v, limit))
		case 1:
			return int64(rng.Intn(64))
		default:
			return rng.Int63n(limit + 1)
		}
	}

	var model []byte
	counts := map[string]int{}
	for i := 0; i < 2000; i++ {
		switch r := rng.Intn(10); {
		case r < 5:
			off, n := pick(40000), pick(9000)
			p := make([]byte, n)
			rng.Read(p)
			got, err := c.WriteAt(p, off)
			if err != nil || got != int(n) {
				t.Fatalf("op %d: WriteAt(len %d, off %d) = %d, %v", i, n, off, got, err)
			}
			if n > 0 {
				if end := off + n; end > int64(len(model)) {
					model = append(model, make([]byte, end-int64(len(model)))...)
				}
				copy(model[off:], p)
			}
			counts["write"]++
		case r < 7:
			n := pick(40000)
			if rng.Intn(20) == 0 {
				n = 0
			}
			if err := c.Truncate(n); err != nil {
				t.Fatalf("op %d: Truncate(%d): %v", i, n, err)
			}
			if n <= int64(len(model)) {
				model = model[:n]
			} else {
				model = append(model, make([]byte, n-int64(len(model)))...)
			}
			counts["truncate"]++
		default:
			off, n := pick(45000), pick(9000)
			got := make([]byte, n)
			want := make([]byte, n)
			gn, gerr := c.ReadAt(got, off)
			wn, werr := bytes.NewReader(model).ReadAt(want, off)
			if gn != wn || gerr != werr || !bytes.Equal(got[:gn], want[:wn]) {
				t.Fatalf("op %d: ReadAt(len %d, off %d) = %d, %v; want %d, %v (size %d)",
					i, n, off, gn, gerr, wn, werr, len(model))
			}
			counts["read"]++
			// A read changes nothing: re-check sizes only (the full content
			// was compared after the last mutating op).
			if got := mustSize(t, c); got != int64(len(model)) {
				t.Fatalf("op %d: Size = %d, want %d", i, got, len(model))
			}
			if got := rawSize(t, f); got != CipherSize(int64(len(model))) {
				t.Fatalf("op %d: cipher size = %d, want %d", i, got, CipherSize(int64(len(model))))
			}
			continue
		}
		checkContent(t, f, c, model)
	}
	t.Logf("ops: %v, final size %d", counts, len(model))

	c2 := openContent(t, reopenFile(t, f), m)
	if got := readAll(t, c2); !bytes.Equal(got, model) {
		t.Fatalf("reopened content differs at %d", firstDiff(got, model))
	}
}

// TestConcurrentWriters shares ONE Content between goroutines with no
// caller-side lock, as the FUSE layer does for all handles of an inode.
func TestConcurrentWriters(t *testing.T) {
	t.Run("disjoint", func(t *testing.T) {
		f := newFile(t)
		m := testMaster(t)
		c := openContent(t, f, m)

		const (
			writers = 8
			pieces  = 48
			pieceLn = 1500 // not block-aligned: neighbours share blocks
		)
		want := make([]byte, pieces*pieceLn)
		jobs := make([][]int, writers)
		payload := make([][]byte, pieces)
		for k := 0; k < pieces; k++ {
			if k%7 == 3 { // never written: must read back as zeros
				continue
			}
			payload[k] = randBytes(t, pieceLn)
			copy(want[k*pieceLn:], payload[k])
			jobs[k%writers] = append(jobs[k%writers], k)
		}
		for w := range jobs { // random order: past-EOF writes race
			rand.Shuffle(len(jobs[w]), func(i, j int) { jobs[w][i], jobs[w][j] = jobs[w][j], jobs[w][i] })
		}

		start := make(chan struct{})
		done := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, writers+1)
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(ks []int) {
				defer wg.Done()
				<-start
				for _, k := range ks {
					if n, err := c.WriteAt(payload[k], int64(k*pieceLn)); err != nil || n != pieceLn {
						errs <- err
						return
					}
				}
			}(jobs[w])
		}
		// A concurrent reader: every byte it sees is either still zero or
		// already the final value.
		var rg sync.WaitGroup
		rg.Add(1)
		go func() {
			defer rg.Done()
			<-start
			buf := make([]byte, len(want))
			for {
				select {
				case <-done:
					return
				default:
				}
				n, err := c.ReadAt(buf, 0)
				if err != nil && err != io.EOF {
					errs <- err
					return
				}
				for i := 0; i < n; i++ {
					if buf[i] != 0 && buf[i] != want[i] {
						errs <- errors.New("reader saw a byte that is neither zero nor final")
						return
					}
				}
			}
		}()
		close(start)
		wg.Wait()
		close(done)
		rg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		checkContent(t, f, c, want)
		c2 := openContent(t, reopenFile(t, f), m)
		if got := readAll(t, c2); !bytes.Equal(got, want) {
			t.Fatalf("reopened content differs at %d", firstDiff(got, want))
		}
	})

	t.Run("overlapping", func(t *testing.T) {
		f := newFile(t)
		c := openContent(t, f, testMaster(t))

		const (
			writers = 6
			readers = 3
			rounds  = 15
			off     = tBlock
			length  = 3 * tBlock
		)
		payloads := make([][]byte, writers)
		for w := range payloads {
			payloads[w] = randBytes(t, length)
		}
		mustWrite(t, c, payloads[0], off)
		isPayload := func(b []byte) bool {
			for _, p := range payloads {
				if bytes.Equal(b, p) {
					return true
				}
			}
			return false
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, writers+readers)
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(p []byte) {
				defer wg.Done()
				<-start
				for i := 0; i < rounds; i++ {
					if n, err := c.WriteAt(p, off); err != nil || n != len(p) {
						errs <- err
						return
					}
				}
			}(payloads[w])
		}
		for r := 0; r < readers; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				buf := make([]byte, length)
				for i := 0; i < rounds; i++ {
					n, err := c.ReadAt(buf, off)
					if err != nil || n != length {
						errs <- err
						return
					}
					if !isPayload(buf) {
						errs <- errors.New("read a mix of payloads")
						return
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}

		got := readAll(t, c)
		if int64(len(got)) != off+length || !bytes.Equal(got[:off], make([]byte, off)) {
			t.Fatalf("size %d or zero prefix wrong", len(got))
		}
		if !isPayload(got[off:]) {
			t.Fatal("final range is not exactly one writer's payload")
		}
	})
}

// TestLargeBatches: writes and reads spanning several batches of maxBatch
// blocks (grow from empty, overwrite inside, a gap far past the end) give
// back exactly what was written.
func TestLargeBatches(t *testing.T) {
	m := testMaster(t)
	f := newFile(t)
	c := openContent(t, f, m)
	big := randBytes(t, 3*maxBatch*blockSize+777)
	mustWrite(t, c, big, 0)
	mid := randBytes(t, maxBatch*blockSize+5000)
	mustWrite(t, c, mid, 3000)
	want := append([]byte(nil), big...)
	copy(want[3000:], mid)
	gapAt := int64(len(want)) + 2*maxBatch*blockSize + 123
	tail := randBytes(t, 999)
	mustWrite(t, c, tail, gapAt)
	want = append(want, make([]byte, gapAt-int64(len(want)))...)
	want = append(want, tail...)
	checkContent(t, f, c, want)
	if got := readAll(t, openContent(t, reopenFile(t, f), m)); !bytes.Equal(got, want) {
		t.Fatal("reopened content differs")
	}
}
