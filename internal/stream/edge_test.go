package stream

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/UserXXone/cryptr/internal/custom"
)

// TestFullFinalChunk: when the inner plaintext is a multiple of ChunkSize,
// the final chunk is full and the reader only learns it is final from the
// empty look-ahead. Such streams open, and losing or adding a chunk fails.
func TestFullFinalChunk(t *testing.T) {
	m := key(3)
	hl := int64(23 + len(testMeta(0).Name))
	for _, tc := range []struct {
		n     int   // content bytes
		padTo int64 // inner plaintext
	}{
		{ChunkSize - int(hl), ChunkSize},       // one full chunk, no padding
		{2*ChunkSize - int(hl), 2 * ChunkSize}, // two full chunks, no padding
		{1000, 2 * ChunkSize},                  // content, then padding to a full chunk
		{ChunkSize - int(hl), 3 * ChunkSize},   // content ends at the first boundary
	} {
		if tc.padTo%ChunkSize != 0 {
			t.Fatalf("bad case %+v", tc)
		}
		data := content(tc.n)
		ct := seal(t, m, data, tc.padTo)
		if int64(len(ct)) != OutputLen(tc.padTo) {
			t.Fatalf("%+v: len %d, want %d", tc, len(ct), OutputLen(tc.padTo))
		}
		_, r, err := Open(iotest.HalfReader(bytes.NewReader(ct)), m)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("%+v: content %d bytes, %v", tc, len(got), err)
		}
		chunks := int(tc.padTo / ChunkSize)
		if chunks > 1 {
			if err := readAll(ct[:32+(chunks-1)*rawChunk], m); err == nil {
				t.Fatalf("%+v: last full chunk dropped: no error", tc)
			}
		}
		if err := readAll(append(append([]byte(nil), ct...), ct[32:32+rawChunk]...), m); err == nil {
			t.Fatalf("%+v: chunk appended: no error", tc)
		}
	}
}

// TestHeaderSpansTwoChunks: a 65535-byte name puts the inner header across
// the first chunk boundary.
func TestHeaderSpansTwoChunks(t *testing.T) {
	m := key(4)
	meta := testMeta(10)
	meta.Name = strings.Repeat("n", 65535)
	data := content(10)
	padTo := Plan(meta.Size, len(meta.Name), 2048, false)
	if padTo <= ChunkSize {
		t.Fatalf("padTo %d: header does not span two chunks", padTo)
	}
	var out bytes.Buffer
	if err := Seal(&out, m, meta, bytes.NewReader(data), padTo, custom.Fast); err != nil {
		t.Fatal(err)
	}
	ct := out.Bytes()
	got, r, err := Open(iotest.OneByteReader(bytes.NewReader(ct)), m)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != meta.Name || got.Size != 10 {
		t.Fatalf("meta: name %d bytes, size %d", len(got.Name), got.Size)
	}
	if b, err := io.ReadAll(r); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("content %q, %v", b, err)
	}
	// Only the first chunk: the header cannot be completed.
	if _, _, err := Open(bytes.NewReader(ct[:32+rawChunk]), m); err == nil {
		t.Fatal("first chunk alone: header accepted")
	} else if !errors.Is(err, ErrFormat) && !strings.Contains(err.Error(), "authentication") {
		t.Fatalf("first chunk alone: %v", err)
	}
}
