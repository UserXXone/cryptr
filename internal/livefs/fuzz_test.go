package livefs

import (
	"math"
	"testing"
)

// FuzzNamesDecrypt feeds arbitrary on-disk names to Decrypt. It must not
// panic, and a name it accepts must be exactly the encryption of the result
// (no second spelling of a name, no unauthenticated name).
func FuzzNamesDecrypt(f *testing.F) {
	n := testNames(5)
	iv := [16]byte{9, 8, 7}
	for _, name := range []string{"a", "abc", "héllo", "x.txt"} {
		enc, err := n.Encrypt(iv, name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(enc)
		f.Add(enc[:len(enc)-1] + "B")
	}
	f.Add("")
	f.Add("!!!!")
	f.Add("AAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add(n.DirIVName())
	f.Fuzz(func(t *testing.T, enc string) {
		name, err := n.Decrypt(iv, enc)
		if err != nil {
			return
		}
		again, err := n.Encrypt(iv, name)
		if err != nil || again != enc {
			t.Fatalf("Decrypt(%q) = %q, which encrypts to %q, %v", enc, name, again, err)
		}
	})
}

// FuzzPlainSize: PlainSize must not panic, and every size it accepts must
// map back through CipherSize.
func FuzzPlainSize(f *testing.F) {
	for _, s := range []int64{0, 1, 31, 32, 33, 90, 91, 4186, 4187, 4246, 8340, -1, math.MaxInt64, math.MinInt64} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cs int64) {
		ps, err := PlainSize(cs)
		if err != nil {
			return
		}
		if ps < 0 || ps > maxPlainSize+blockSize {
			t.Fatalf("PlainSize(%d) = %d", cs, ps)
		}
		if got := CipherSize(ps); got != cs {
			t.Fatalf("CipherSize(PlainSize(%d) = %d) = %d", cs, ps, got)
		}
	})
}
