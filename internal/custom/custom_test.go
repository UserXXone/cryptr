package custom

import (
	"bytes"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"testing"
)

// testKey returns a fixed, seed-dependent key so every test is deterministic.
func testKey(seed byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = seed + byte(i)*31
	}
	return k
}

// testData returns n deterministic pseudo-random bytes.
func testData(n int) []byte {
	var seed [32]byte
	seed[0] = byte(n)
	p := make([]byte, n)
	mrand.NewChaCha8(seed).Read(p)
	return p
}

// diffCount returns how many positions differ between two equal-length slices.
func diffCount(a, b []byte) int {
	d := 0
	for i := range a {
		if a[i] != b[i] {
			d++
		}
	}
	return d
}

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: did not panic", name)
		}
	}()
	f()
}

func TestRoundTrip(t *testing.T) {
	key := testKey(1)
	sealer, opener := New(key), New(key) // separate instances: New must be deterministic
	for _, n := range []int{0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 100, 4096, 65568, 65571} {
		for _, rounds := range []int{8, 64, 4096} {
			t.Run(fmt.Sprintf("len=%d/rounds=%d", n, rounds), func(t *testing.T) {
				in := testData(n)
				orig := bytes.Clone(in)
				idx := uint64(n)<<16 | uint64(rounds)

				sealed := sealer.Seal(idx, rounds, in)
				if !bytes.Equal(in, orig) {
					t.Fatal("Seal modified its input")
				}
				sealedCopy := bytes.Clone(sealed)

				got, gotRounds, err := opener.Open(idx, sealed)
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				if !bytes.Equal(sealed, sealedCopy) {
					t.Fatal("Open modified its input")
				}
				if gotRounds != rounds {
					t.Fatalf("Open returned rounds %d, want %d", gotRounds, rounds)
				}
				if !bytes.Equal(got, orig) {
					t.Fatal("Open(Seal(p)) != p")
				}
			})
		}
	}
}

// TestKnownAnswer pins the output format (v2): data sealed today must open
// after any refactor. The vectors were cross-checked against an independent
// reference implementation (Python, per-byte loops over the design notes):
// whole words only, and lengths with a tail of 1..7 bytes.
func TestKnownAnswer(t *testing.T) {
	c := New(testKey(0x42))
	check := func(idx uint64, rounds int, in []byte, want string) {
		t.Helper()
		if got := hex.EncodeToString(c.Seal(idx, rounds, in)); got != want {
			t.Fatalf("Seal(%d bytes) = %s\nwant   %s", len(in), got, want)
		}
		sealed, _ := hex.DecodeString(want)
		got, r, err := c.Open(idx, sealed)
		if err != nil || r != rounds || !bytes.Equal(got, in) {
			t.Fatalf("Open(%d bytes) = %x, %d, %v", len(in), got, r, err)
		}
	}
	check(0x0102030405060708, 8, []byte("Cryptr custom layer known answer"),
		"72af7f781bbe28c6a6a89443c6f806e81495609ea32db33b02b585fc3b0cbefba72a")
	for _, v := range []struct {
		n    int
		want string
	}{
		{1, "b61a19"},
		{5, "bfc0b6196b9fd6"},
		{8, "4f91b6fb73c919122887"},
		{13, "4299f54d959f1307b6023c19c424b4"},
		{37, "112b80fd7664ca9d085cb00f6e6b5aa2a8e646ad6f16b6caa898c8ecf48a26e019f706ecbe29df"},
	} {
		in := make([]byte, v.n)
		for i := range in {
			in[i] = byte(i*7 + 3)
		}
		check(99, 9, in, v.want)
	}
}

// TestInverse checks the modular inverse of the multipliers.
func TestInverse(t *testing.T) {
	for _, m := range []uint64{1, 3, 0xFFFFFFFFFFFFFFFF, 0x9E3779B97F4A7C15, 12345678901234567} {
		if m*inverse(m) != 1 {
			t.Errorf("inverse(%#x) wrong", m)
		}
	}
}

func TestOverhead(t *testing.T) {
	if Overhead != 2 {
		t.Fatalf("Overhead = %d, want 2", Overhead)
	}
	c := New(testKey(2))
	for _, n := range []int{0, 1, 2, 17, 4096, 65536} {
		if got := len(c.Seal(3, MinRounds, make([]byte, n))); got != n+Overhead {
			t.Errorf("len(Seal(%d bytes)) = %d, want %d", n, got, n+Overhead)
		}
	}
}

func TestIndexChangesOutput(t *testing.T) {
	c := New(testKey(3))
	in := testData(4096)
	a, b := c.Seal(0, 16, in), c.Seal(1, 16, in)
	if d := diffCount(a, b); d*10 < len(a)*9 {
		t.Fatalf("idx 0 vs 1: only %d of %d bytes differ", d, len(a))
	}
}

func TestKeyChangesOutput(t *testing.T) {
	in := make([]byte, 4096) // zeros: only the key can make the outputs differ
	a := New(testKey(4)).Seal(7, 16, in)
	b := New(testKey(5)).Seal(7, 16, in)
	if d := diffCount(a, b); d*10 < len(a)*9 {
		t.Fatalf("two keys: only %d of %d bytes differ", d, len(a))
	}
}

func TestAvalanche(t *testing.T) {
	c := New(testKey(6))
	in := testData(4096)
	base := c.Seal(11, MinRounds, in)
	for _, bit := range []int{0, 7, 4096*8/2 + 3, 4096*8 - 1} {
		mod := bytes.Clone(in)
		mod[bit/8] ^= 1 << (bit % 8)
		out := c.Seal(11, MinRounds, mod)
		if d := diffCount(base, out); d*10 < len(base)*9 {
			t.Errorf("flip bit %d: only %d of %d output bytes differ", bit, d, len(base))
		}
	}
}

func TestZeroInputLooksRandom(t *testing.T) {
	c := New(testKey(7))
	zeros := make([]byte, 1<<20)
	// rounds 1 checks the whitening: a single round alone maps periodic input
	// to periodic output.
	for _, rounds := range []int{1, 16} {
		out := c.Seal(0, rounds, zeros)
		var counts [256]int
		for _, v := range out {
			counts[v]++
		}
		want := float64(len(out)) / 256
		var chi2 float64
		for _, got := range counts {
			d := float64(got) - want
			chi2 += d * d / want
		}
		// 255 degrees of freedom: mean 255, sd ~22.6; 400 is ~6.4 sd out.
		if chi2 >= 400 {
			t.Errorf("rounds %d: chi-square over byte counts = %.1f, want < 400", rounds, chi2)
		}
	}
}

func TestOpenRejectsShortAndBadRounds(t *testing.T) {
	c := New(testKey(8))
	for _, n := range []int{0, 1} {
		if _, _, err := c.Open(0, make([]byte, n)); err == nil {
			t.Errorf("Open(%d bytes): no error", n)
		}
	}
	if _, _, err := c.Open(0, nil); err == nil {
		t.Error("Open(nil): no error")
	}
	in := testData(100)
	for _, rounds := range []int{1, MinRounds - 1, MaxRounds + 1, 65535} {
		if _, _, err := c.Open(9, c.Seal(9, rounds, in)); err == nil {
			t.Errorf("Open accepted rounds %d", rounds)
		}
	}
	for _, rounds := range []int{MinRounds, MaxRounds} {
		if _, got, err := c.Open(9, c.Seal(9, rounds, in)); err != nil || got != rounds {
			t.Errorf("Open at boundary rounds %d: got %d, %v", rounds, got, err)
		}
	}
}

func TestSealPanicsOnBadRounds(t *testing.T) {
	c := New(testKey(9))
	for _, rounds := range []int{-1, 0, 65536} {
		mustPanic(t, fmt.Sprintf("Seal(rounds=%d)", rounds), func() { c.Seal(0, rounds, []byte("x")) })
	}
}

func TestStrengthRanges(t *testing.T) {
	if MinRounds != 8 || MaxRounds != 4096 {
		t.Fatalf("MinRounds, MaxRounds = %d, %d; want 8, 4096", MinRounds, MaxRounds)
	}
	cases := []struct {
		name                 string
		s                    Strength
		backupMin, backupMax int
		liveMin, liveMax     int
	}{
		{"fast", Fast, 16, 64, 8, 16},
		{"medium", Medium, 64, 256, 16, 32},
		{"ultra", Ultra, 16, 4096, 16, 64},
	}
	for _, tc := range cases {
		s, err := ParseStrength(tc.name)
		if err != nil || s != tc.s {
			t.Errorf("ParseStrength(%q) = %v, %v; want %v", tc.name, s, err, tc.s)
		}
		if got := tc.s.String(); got != tc.name {
			t.Errorf("%d.String() = %q, want %q", tc.s, got, tc.name)
		}
		if lo, hi := tc.s.BackupRange(); lo != tc.backupMin || hi != tc.backupMax {
			t.Errorf("%s BackupRange = [%d, %d], want [%d, %d]", tc.name, lo, hi, tc.backupMin, tc.backupMax)
		}
		if lo, hi := tc.s.LiveRange(); lo != tc.liveMin || hi != tc.liveMax {
			t.Errorf("%s LiveRange = [%d, %d], want [%d, %d]", tc.name, lo, hi, tc.liveMin, tc.liveMax)
		}
		// Whatever a strength picks must be accepted by Open.
		for _, r := range [][2]int{{tc.backupMin, tc.backupMax}, {tc.liveMin, tc.liveMax}} {
			if r[0] < MinRounds || r[1] > MaxRounds {
				t.Errorf("%s range %v outside [MinRounds, MaxRounds]", tc.name, r)
			}
		}
	}
	for _, bad := range []string{"", "extreme", "Fast", "fast "} {
		if _, err := ParseStrength(bad); err == nil {
			t.Errorf("ParseStrength(%q): no error", bad)
		}
	}
}

func TestRandomRounds(t *testing.T) {
	if got := RandomRounds(5, 5); got != 5 {
		t.Fatalf("RandomRounds(5, 5) = %d", got)
	}
	seen := map[int]int{}
	for range 2000 {
		r := RandomRounds(8, 11)
		if r < 8 || r > 11 {
			t.Fatalf("RandomRounds(8, 11) = %d", r)
		}
		seen[r]++
	}
	for r := 8; r <= 11; r++ {
		if seen[r] == 0 {
			t.Errorf("RandomRounds(8, 11) never returned %d in 2000 draws", r)
		}
	}
}

func BenchmarkSeal64K(b *testing.B) { benchSeal(b, 65536, 16, 64, 4096) }
func BenchmarkSeal4K(b *testing.B)  { benchSeal(b, 4096, 8, 64) }

func benchSeal(b *testing.B, size int, rounds ...int) {
	c := New(testKey(10))
	in := testData(size)
	for _, r := range rounds {
		b.Run(fmt.Sprintf("rounds=%d", r), func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.Seal(uint64(i), r, in)
			}
		})
	}
}

func TestStrengthValid(t *testing.T) {
	for _, s := range []Strength{Fast, Medium, Ultra} {
		if !s.Valid() {
			t.Errorf("%v.Valid() = false", s)
		}
	}
	for _, s := range []Strength{3, 7, 255} {
		if s.Valid() {
			t.Errorf("Strength(%d).Valid() = true", s)
		}
	}
}
