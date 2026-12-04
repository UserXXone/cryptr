package textenc

import (
	"bytes"
	"io"
	"testing"
)

// Golden vectors: they freeze the sealed text (unchanged since v1). If one of these
// tests fails, existing sealed files no longer open: do not change the
// expected values; add a new format version instead.

func TestGoldenAlphabet(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	const want = `Hj(!9ent$72J-:4F=dGY8_)ay?P5bkUh*@Du.Ng6E[qMWop/+l30w~QZIv}BsXx1fVO]|{mr#LT%ziCAK^RSc`
	if a := Alphabet(key); string(a[:]) != want {
		t.Fatalf("Alphabet = %s\nwant       %s", a[:], want)
	}

	// Text of fixed bytes under that alphabet.
	a := Alphabet(key)
	const text = `_vl6TN.4M?u|^^Ku@p9YgsInpF1`
	var out bytes.Buffer
	e := NewEncoder(&out, &a)
	e.Write([]byte("Cryptr golden text v1"))
	e.Close()
	if out.String() != text {
		t.Fatalf("encoded %q, want %q", out.String(), text)
	}
	got, err := io.ReadAll(NewDecoder(bytes.NewReader([]byte(text)), &a))
	if err != nil || string(got) != "Cryptr golden text v1" {
		t.Fatalf("decoded %q, %v", got, err)
	}
}
