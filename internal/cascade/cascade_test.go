package cascade

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func newKeys(t *testing.T) (*[32]byte, *[32]byte) {
	t.Helper()
	var m, f [32]byte
	rand.Read(m[:])
	rand.Read(f[:])
	return &m, &f
}

func newCipher(t *testing.T) (*Cipher, *[32]byte, *[32]byte) {
	t.Helper()
	m, f := newKeys(t)
	c, err := New(m, f)
	if err != nil {
		t.Fatal(err)
	}
	return c, m, f
}

func TestOverheadConstants(t *testing.T) {
	c, _, _ := newCipher(t)
	if got := len(c.SealChunk(0, false, 16, nil)); got != ChunkOverhead {
		t.Fatalf("chunk overhead %d != %d", got, ChunkOverhead)
	}
	b, err := c.SealBlock(0, false, 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != BlockOverhead {
		t.Fatalf("block overhead %d != %d", len(b), BlockOverhead)
	}
}

func TestChunkRoundTrip(t *testing.T) {
	c, _, _ := newCipher(t)
	for _, n := range []int{0, 1, 4096, 65536} {
		p := make([]byte, n)
		rand.Read(p)
		orig := append([]byte(nil), p...)
		for _, final := range []bool{false, true} {
			ct := c.SealChunk(7, final, 16, p)
			if len(ct) != n+ChunkOverhead {
				t.Fatalf("len %d", len(ct))
			}
			ctCopy := append([]byte(nil), ct...)
			got, err := c.OpenChunk(7, final, ct)
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("n=%d final=%v err=%v", n, final, err)
			}
			if !bytes.Equal(ct, ctCopy) || !bytes.Equal(p, orig) {
				t.Fatal("input mutated")
			}
		}
	}
}

func TestChunkDeterministic(t *testing.T) {
	c, _, _ := newCipher(t)
	p := []byte("hello")
	if !bytes.Equal(c.SealChunk(1, false, 20, p), c.SealChunk(1, false, 20, p)) {
		t.Fatal("chunk sealing not deterministic")
	}
}

func TestBlockRoundTrip(t *testing.T) {
	c, _, _ := newCipher(t)
	for _, n := range []int{0, 1, 4096, 65536} {
		p := make([]byte, n)
		rand.Read(p)
		for _, final := range []bool{false, true} {
			ct, err := c.SealBlock(3, final, 12, p)
			if err != nil {
				t.Fatal(err)
			}
			if len(ct) != n+BlockOverhead {
				t.Fatalf("len %d", len(ct))
			}
			ctCopy := append([]byte(nil), ct...)
			got, err := c.OpenBlock(3, final, ct)
			if err != nil || !bytes.Equal(got, p) {
				t.Fatalf("n=%d final=%v err=%v", n, final, err)
			}
			if !bytes.Equal(ct, ctCopy) {
				t.Fatal("input mutated")
			}
		}
	}
}

func TestBlockWrongFinal(t *testing.T) {
	c, _, _ := newCipher(t)
	for _, final := range []bool{false, true} {
		ct, err := c.SealBlock(4, final, 8, []byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.OpenBlock(4, !final, ct); !errors.Is(err, ErrAuth) {
			t.Fatalf("sealed final=%v, opened final=%v: got %v", final, !final, err)
		}
	}
}

// TestAADLayout pins the on-disk AAD formats: chunk fileID||idx||final (41
// bytes), block fileID||idx||final||'B' (42 bytes).
func TestAADLayout(t *testing.T) {
	c, _, f := newCipher(t)
	idx := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	for _, final := range []bool{false, true} {
		fb := byte(0)
		if final {
			fb = 1
		}
		wantChunk := append(append(append([]byte{}, f[:]...), idx...), fb)
		if got := c.chunkAAD(0x0102030405060708, final); !bytes.Equal(got, wantChunk) {
			t.Fatalf("chunk AAD final=%v = %x, want %x", final, got, wantChunk)
		}
		wantBlock := append(append([]byte{}, wantChunk...), 'B')
		if got := c.blockAAD(0x0102030405060708, final); !bytes.Equal(got, wantBlock) {
			t.Fatalf("block AAD final=%v = %x, want %x", final, got, wantBlock)
		}
	}
}

func TestChunkWrongIndex(t *testing.T) {
	c, _, _ := newCipher(t)
	ct := c.SealChunk(1, false, 16, []byte("data"))
	if _, err := c.OpenChunk(2, false, ct); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestChunkWrongFinal(t *testing.T) {
	c, _, _ := newCipher(t)
	ct := c.SealChunk(1, false, 16, []byte("data"))
	if _, err := c.OpenChunk(1, true, ct); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestChunkOtherFileID(t *testing.T) {
	c, m, _ := newCipher(t)
	ct := c.SealChunk(1, false, 16, []byte("data"))
	var f2 [32]byte
	rand.Read(f2[:])
	c2, err := New(m, &f2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.OpenChunk(1, false, ct); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestWrongMasterKey(t *testing.T) {
	c, _, f := newCipher(t)
	ct := c.SealChunk(1, false, 16, []byte("data"))
	var m2 [32]byte
	rand.Read(m2[:])
	c2, _ := New(&m2, f)
	if _, err := c2.OpenChunk(1, false, ct); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestBlockWrongIndex(t *testing.T) {
	c, _, _ := newCipher(t)
	ct, _ := c.SealBlock(1, false, 8, []byte("data"))
	if _, err := c.OpenBlock(2, false, ct); !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v", err)
	}
}

func TestShortInput(t *testing.T) {
	c, _, _ := newCipher(t)
	for n := 0; n < ChunkOverhead; n++ {
		if _, err := c.OpenChunk(0, false, make([]byte, n)); !errors.Is(err, ErrAuth) {
			t.Fatalf("chunk n=%d got %v", n, err)
		}
	}
	for n := 0; n < BlockOverhead; n++ {
		if _, err := c.OpenBlock(0, false, make([]byte, n)); !errors.Is(err, ErrAuth) {
			t.Fatalf("block n=%d got %v", n, err)
		}
	}
}

func TestEveryBitFlipFails(t *testing.T) {
	c, _, _ := newCipher(t)
	p := make([]byte, 64)
	rand.Read(p)
	chunk := c.SealChunk(5, true, 16, p)
	block, _ := c.SealBlock(5, true, 16, p)
	for i := range chunk {
		for b := 0; b < 8; b++ {
			chunk[i] ^= 1 << b
			if _, err := c.OpenChunk(5, true, chunk); !errors.Is(err, ErrAuth) {
				t.Fatalf("chunk byte %d bit %d: %v", i, b, err)
			}
			chunk[i] ^= 1 << b
		}
	}
	for i := range block {
		for b := 0; b < 8; b++ {
			block[i] ^= 1 << b
			if _, err := c.OpenBlock(5, true, block); !errors.Is(err, ErrAuth) {
				t.Fatalf("block byte %d bit %d: %v", i, b, err)
			}
			block[i] ^= 1 << b
		}
	}
}

func TestBlockNonceRandom(t *testing.T) {
	c, _, _ := newCipher(t)
	p := []byte("same input")
	a, _ := c.SealBlock(1, false, 8, p)
	b, _ := c.SealBlock(1, false, 8, p)
	if bytes.Equal(a, b) || bytes.Equal(a[:24], b[:24]) {
		t.Fatal("nonce reused")
	}
	for _, ct := range [][]byte{a, b} {
		if got, err := c.OpenBlock(1, false, ct); err != nil || !bytes.Equal(got, p) {
			t.Fatal(err)
		}
	}
}

func TestInvalidRounds(t *testing.T) {
	c, _, _ := newCipher(t)
	for _, r := range []int{0, 7, 4097} {
		if _, err := c.SealBlock(0, false, r, nil); err == nil {
			t.Fatalf("SealBlock rounds=%d accepted", r)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("SealChunk rounds=%d did not panic", r)
				}
			}()
			c.SealChunk(0, false, r, nil)
		}()
	}
}
