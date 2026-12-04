package stream

import (
	"bytes"
	"io"
	"testing"

	"github.com/UserXXone/cryptr/internal/custom"
)

// FuzzOpen feeds arbitrary bytes to Open and reads the content. It must not
// panic, and only the untouched sealed seeds may open: anything else is
// garbage under this key and must fail.
func FuzzOpen(f *testing.F) {
	m := key(7)
	var valid [][]byte
	for _, n := range []int{0, 5, 70000} {
		var out bytes.Buffer
		meta := testMeta(n)
		if err := Seal(&out, m, meta, bytes.NewReader(content(n)), Plan(int64(n), len(meta.Name), 100, false), custom.Fast); err != nil {
			f.Fatal(err)
		}
		valid = append(valid, out.Bytes())
		f.Add(out.Bytes())
	}
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 32+rawChunk))
	f.Add(valid[1][:len(valid[1])-1])
	f.Fuzz(func(t *testing.T, data []byte) {
		meta, r, err := Open(bytes.NewReader(data), m)
		if err == nil {
			_, err = io.Copy(io.Discard, r)
		}
		if err != nil {
			return
		}
		for _, v := range valid {
			if bytes.Equal(data, v) {
				return
			}
		}
		t.Fatalf("garbage opened (name %q, size %d)", meta.Name, meta.Size)
	})
}
