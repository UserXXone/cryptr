package textenc

import (
	"bytes"
	"io"
	"testing"
)

// FuzzDecode feeds arbitrary text to the decoder. It must not panic; text it
// accepts must decode to the length its characters imply, and the result
// must survive an encode/decode round trip.
func FuzzDecode(f *testing.F) {
	a := Alphabet(testKey(1))
	f.Add([]byte(""))
	f.Add([]byte("!"))
	f.Add([]byte("\n \t"))
	f.Add(encodeBytes(&a, []byte("hello, world")))
	f.Add(encodeBytes(&a, []byte{0xff, 0xff, 0xff, 0xff, 0xff}))
	f.Add([]byte(`"'\<>&,;` + "`"))
	f.Add(bytes.Repeat([]byte{a[84]}, 5)) // > 2^32-1
	f.Fuzz(func(t *testing.T, text []byte) {
		got, err := io.ReadAll(NewDecoder(bytes.NewReader(text), &a))
		if err != nil {
			return
		}
		digits := 0
		for _, c := range text {
			switch c {
			case ' ', '\t', '\n', '\r', '\v', '\f':
			default:
				digits++
			}
		}
		if want := digits/5*4 + max(0, digits%5-1); len(got) != want {
			t.Fatalf("%d digits decoded to %d bytes, want %d", digits, len(got), want)
		}
		back, err := io.ReadAll(NewDecoder(bytes.NewReader(encodeBytes(&a, got)), &a))
		if err != nil || !bytes.Equal(back, got) {
			t.Fatalf("re-encoded text does not decode back: %v", err)
		}
	})
}

func encodeBytes(a *[85]byte, data []byte) []byte {
	var buf bytes.Buffer
	e := NewEncoder(&buf, a)
	e.Write(data)
	e.Close()
	return buf.Bytes()
}
