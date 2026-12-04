package stream

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"testing"
	"testing/iotest"
	"time"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
)

func key(b byte) *[32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	return &k
}

func testMeta(n int) Meta {
	return Meta{Name: "dir/файл.txt", Mode: 0o640, ModTime: time.Unix(1700000000, 123456789), Size: int64(n)}
}

func content(n int) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(int64(n))).Read(b)
	return b
}

func seal(t *testing.T, m *[32]byte, data []byte, padTo int64) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := Seal(&out, m, testMeta(len(data)), bytes.NewReader(data), padTo, custom.Fast); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestRoundTrip(t *testing.T) {
	m := key(1)
	for _, n := range []int{0, 1, 65535, 65536, 65537, 196613} {
		data := content(n)
		hl := int64(23 + len(testMeta(0).Name))
		for _, padTo := range []int64{hl + int64(n), Plan(int64(n), len(testMeta(0).Name), 2048, true)} {
			ct := seal(t, m, data, padTo)
			if int64(len(ct)) != OutputLen(padTo) {
				t.Fatalf("n=%d padTo=%d: len %d want %d", n, padTo, len(ct), OutputLen(padTo))
			}
			meta, r, err := Open(iotest.OneByteReader(bytes.NewReader(ct)), m)
			if err != nil {
				t.Fatal(err)
			}
			want := testMeta(n)
			if meta.Name != want.Name || meta.Mode != fs.FileMode(0o640) || !meta.ModTime.Equal(want.ModTime) || meta.Size != want.Size {
				t.Fatalf("meta %+v", meta)
			}
			got, err := io.ReadAll(iotest.OneByteReader(r))
			if err != nil {
				t.Fatalf("n=%d: %v", n, err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("n=%d content mismatch", n)
			}
		}
	}
}

func TestEmptyPlaintextChunk(t *testing.T) {
	if OutputLen(0) != 32+cascade.ChunkOverhead {
		t.Fatal("OutputLen(0)")
	}
}

func readAll(ct []byte, m *[32]byte) error {
	_, r, err := Open(bytes.NewReader(ct), m)
	if err != nil {
		return err
	}
	_, err = io.ReadAll(r)
	return err
}

func TestTruncatedFails(t *testing.T) {
	m := key(1)
	ct := seal(t, m, content(150000), 150100)
	for _, cut := range []int{rawChunk, 1} {
		if err := readAll(ct[:len(ct)-cut], m); err == nil {
			t.Fatalf("cut %d: no error", cut)
		}
	}
	if err := readAll(ct[:32+rawChunk], m); err == nil {
		t.Fatal("only first chunk: no error")
	}
	if err := readAll(ct[:32], m); err == nil {
		t.Fatal("no chunks: no error")
	}
	if err := readAll(ct[:10], m); err == nil {
		t.Fatal("short id: no error")
	}
}

func TestSwappedChunksFail(t *testing.T) {
	m := key(1)
	ct := seal(t, m, content(200000), 200000+40)
	sw := append([]byte(nil), ct...)
	a, b := sw[32:32+rawChunk], sw[32+rawChunk:32+2*rawChunk]
	tmp := append([]byte(nil), a...)
	copy(a, b)
	copy(b, tmp)
	if err := readAll(sw, m); err == nil {
		t.Fatal("swapped: no error")
	}
}

func TestAppendedGarbageFails(t *testing.T) {
	m := key(1)
	for _, n := range []int{100, 70000} {
		ct := seal(t, m, content(n), int64(n)+40)
		if err := readAll(append(ct, 1, 2, 3), m); err == nil {
			t.Fatalf("n=%d garbage: no error", n)
		}
		if err := readAll(append(ct, make([]byte, rawChunk)...), m); err == nil {
			t.Fatalf("n=%d garbage chunk: no error", n)
		}
	}
}

func TestWrongMasterFails(t *testing.T) {
	ct := seal(t, key(1), content(1000), 1100)
	_, _, err := Open(bytes.NewReader(ct), key(2))
	if !errors.Is(err, cascade.ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestShortSourceFails(t *testing.T) {
	var out bytes.Buffer
	meta := testMeta(100)
	if err := Seal(&out, key(1), meta, bytes.NewReader(content(50)), 200, custom.Fast); err == nil {
		t.Fatal("short source: no error")
	}
	if err := Seal(&out, key(1), testMeta(10), bytes.NewReader(content(50)), 200, custom.Fast); err == nil {
		t.Fatal("long source: no error")
	}
	if err := Seal(&out, key(1), testMeta(100), bytes.NewReader(content(100)), 50, custom.Fast); err == nil {
		t.Fatal("padTo too small: no error")
	}
	bad := testMeta(0)
	bad.Name = string(make([]byte, 65536))
	if err := Seal(&out, key(1), bad, bytes.NewReader(nil), 1<<20, custom.Fast); err == nil {
		t.Fatal("long name: no error")
	}
	bad = testMeta(0)
	bad.Size = -1
	if err := Seal(&out, key(1), bad, bytes.NewReader(nil), 1000, custom.Fast); err == nil {
		t.Fatal("negative size: no error")
	}
}

func TestNoFixedPrefix(t *testing.T) {
	a := seal(t, key(1), []byte("x"), 100)
	b := seal(t, key(1), []byte("x"), 100)
	if bytes.Equal(a[:32], b[:32]) || bytes.Equal(a[32:40], b[32:40]) {
		t.Fatal("outputs share fixed bytes")
	}
}

func TestLongSourceNoPadding(t *testing.T) {
	hl := int64(23 + len(testMeta(0).Name))
	for _, size := range []int{10, 0} {
		var out bytes.Buffer
		err := Seal(&out, key(1), testMeta(size), bytes.NewReader(content(size+40)), hl+int64(size), custom.Fast)
		if err == nil {
			t.Fatalf("size=%d: long source with padTo==hl+Size: no error", size)
		}
	}
	// Exact source with no padding still works.
	if err := Seal(io.Discard, key(1), testMeta(10), bytes.NewReader(content(10)), hl+10, custom.Fast); err != nil {
		t.Fatal(err)
	}
}

// TestManyChunksBatches: chunks are opened in parallel batches; with a dozen
// chunks every batch shape is hit. The stream must round-trip, and cutting at
// any chunk boundary, dropping a middle chunk or swapping the last two must
// fail.
func TestManyChunksBatches(t *testing.T) {
	m := key(9)
	data := content(12*ChunkSize - 100)
	ct := seal(t, m, data, int64(len(data))+200)
	nChunks := (len(ct) - 32 + rawChunk - 1) / rawChunk
	if nChunks < 12 {
		t.Fatalf("nChunks = %d", nChunks)
	}
	_, r, err := Open(bytes.NewReader(ct), m)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(iotest.OneByteReader(r))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("round trip: %v", err)
	}
	for k := 1; k < nChunks; k++ {
		if err := readAll(ct[:32+k*rawChunk], m); err == nil {
			t.Fatalf("cut after %d chunks: no error", k)
		}
	}
	drop := append(append([]byte(nil), ct[:32+5*rawChunk]...), ct[32+6*rawChunk:]...)
	if err := readAll(drop, m); err == nil {
		t.Fatal("dropped chunk 5: no error")
	}
	last := len(ct) - (len(ct)-32)%rawChunk // start of the short final chunk
	sw := append(append(append([]byte(nil), ct[:last-rawChunk]...), ct[last:]...), ct[last-rawChunk:last]...)
	if err := readAll(sw, m); err == nil {
		t.Fatal("swapped last two chunks: no error")
	}
}
