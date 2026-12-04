package textenc

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"sort"
	"testing"
	"testing/iotest"
)

func testKey(b byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = b + byte(i)
	}
	return k
}

func encode(t *testing.T, a *[85]byte, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	e := NewEncoder(&buf, a)
	if _, err := e.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wantBase() []byte {
	var s []byte
	for c := byte(33); c <= 126; c++ {
		switch c {
		case '"', '\'', '\\', '`', ',', ';', '<', '>', '&':
			continue
		}
		s = append(s, c)
	}
	return s
}

func TestRoundTripLengths(t *testing.T) {
	a := Alphabet(testKey(1))
	for n := 0; n <= 40; n++ {
		data := make([]byte, n)
		rand.Read(data)
		text := encode(t, &a, data)
		if int64(len(text)) != EncodedLen(int64(n)) {
			t.Fatalf("n=%d: len %d != EncodedLen %d", n, len(text), EncodedLen(int64(n)))
		}
		got, err := io.ReadAll(NewDecoder(bytes.NewReader(text), &a))
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("n=%d: mismatch", n)
		}
	}
}

func TestRoundTripLarge(t *testing.T) {
	a := Alphabet(testKey(2))
	data := make([]byte, 1<<20+3)
	rand.Read(data)
	text := encode(t, &a, data)
	got, err := io.ReadAll(NewDecoder(bytes.NewReader(text), &a))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("large round trip failed: %v", err)
	}
}

func TestOneByteReader(t *testing.T) {
	a := Alphabet(testKey(3))
	data := make([]byte, 1001)
	rand.Read(data)
	text := encode(t, &a, data)
	got, err := io.ReadAll(iotest.OneByteReader(NewDecoder(iotest.OneByteReader(bytes.NewReader(text)), &a)))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("one-byte round trip failed: %v", err)
	}
}

func TestOddWritesSameOutput(t *testing.T) {
	a := Alphabet(testKey(4))
	data := make([]byte, 997)
	rand.Read(data)
	want := encode(t, &a, data)
	for _, step := range []int{1, 2, 3, 5, 7, 13} {
		var buf bytes.Buffer
		e := NewEncoder(&buf, &a)
		for i := 0; i < len(data); i += step {
			j := min(i+step, len(data))
			if n, err := e.Write(data[i:j]); err != nil || n != j-i {
				t.Fatal(n, err)
			}
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf.Bytes(), want) {
			t.Fatalf("step %d differs", step)
		}
	}
}

type closeTracker struct {
	bytes.Buffer
	closed bool
}

func (c *closeTracker) Close() error { c.closed = true; return nil }

func TestCloseDoesNotCloseUnderlying(t *testing.T) {
	a := Alphabet(testKey(5))
	ct := &closeTracker{}
	e := NewEncoder(ct, &a)
	e.Write([]byte("abc"))
	e.Close()
	if ct.closed {
		t.Fatal("underlying writer closed")
	}
	if ct.Len() != 4 {
		t.Fatalf("partial group not flushed: %d", ct.Len())
	}
}

func TestOnlyAlphabetChars(t *testing.T) {
	a := Alphabet(testKey(6))
	data := make([]byte, 4096)
	rand.Read(data)
	text := encode(t, &a, data)
	in := map[byte]bool{}
	for _, c := range a {
		in[c] = true
	}
	for _, c := range text {
		if !in[c] {
			t.Fatalf("char %q not in alphabet", c)
		}
	}
}

func TestAlphabetIsKeyedPermutation(t *testing.T) {
	a1 := Alphabet(testKey(1))
	a2 := Alphabet(testKey(2))
	if a1 != Alphabet(testKey(1)) {
		t.Fatal("not deterministic")
	}
	if a1 == a2 {
		t.Fatal("different keys gave the same alphabet")
	}
	for _, a := range [][85]byte{a1, a2} {
		s := append([]byte(nil), a[:]...)
		sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
		if !bytes.Equal(s, wantBase()) {
			t.Fatal("not a permutation of the base set")
		}
	}
	if len(wantBase()) != 85 {
		t.Fatal("base set size")
	}
}

func TestWhitespaceIgnored(t *testing.T) {
	a := Alphabet(testKey(7))
	data := make([]byte, 100)
	rand.Read(data)
	text := encode(t, &a, data)
	var sp []byte
	ws := []byte(" \t\n\r\v\f")
	for i, c := range text {
		sp = append(sp, c)
		if i%3 == 0 {
			sp = append(sp, ws[i%len(ws)])
		}
	}
	sp = append(sp, '\n')
	got, err := io.ReadAll(NewDecoder(bytes.NewReader(sp), &a))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("whitespace decode failed: %v", err)
	}
}

func TestRejects(t *testing.T) {
	a := Alphabet(testKey(8))
	max := a[84]
	zero := a[0]
	cases := map[string]string{
		"foreign char":    string([]byte{a[1], a[2], '"', a[3], a[4]}),
		"non-ascii":       string([]byte{a[1], 0xff}),
		"lone digit":      string([]byte{a[1], a[2], a[3], a[4], a[5], a[6]}),
		"lone digit only": string([]byte{a[1]}),
		"overflow group":  string([]byte{max, max, max, max, max}),
		"overflow 2^32":   string([]byte{a[83], zero, zero, zero, zero}),
		"overflow padded": string([]byte{max, max, max, max}),
	}
	for name, s := range cases {
		_, err := io.ReadAll(NewDecoder(bytes.NewReader([]byte(s)), &a))
		if !errors.Is(err, ErrInvalidText) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// largest valid group: 0xFFFFFFFF
	var buf bytes.Buffer
	e := NewEncoder(&buf, &a)
	e.Write([]byte{0xff, 0xff, 0xff, 0xff})
	e.Close()
	got, err := io.ReadAll(NewDecoder(&buf, &a))
	if err != nil || !bytes.Equal(got, []byte{0xff, 0xff, 0xff, 0xff}) {
		t.Fatalf("max group: %v %x", err, got)
	}
}

func TestEncodedLen(t *testing.T) {
	if EncodedLen(0) != 0 {
		t.Fatal("0")
	}
	want := map[int64]int64{1: 2, 2: 3, 3: 4, 4: 5, 5: 7, 8: 10}
	for n, w := range want {
		if EncodedLen(n) != w {
			t.Fatalf("EncodedLen(%d)=%d want %d", n, EncodedLen(n), w)
		}
	}
}
