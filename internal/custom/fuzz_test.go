package custom

import (
	"bytes"
	"testing"
)

// FuzzOpen feeds arbitrary bytes to Open. It must not panic. The layer has
// no authentication, so garbage may "open"; but whatever opens must be an
// exact inverse: sealing the result again with the recovered round count
// gives back the input.
func FuzzOpen(f *testing.F) {
	c := New(testKey(3))
	f.Add(uint64(0), []byte{})
	f.Add(uint64(1), []byte{0})
	f.Add(uint64(2), []byte{1, 2})
	f.Add(uint64(3), c.Seal(3, 16, []byte("hello")))
	f.Add(uint64(9), c.Seal(9, MaxRounds, testData(100)))
	f.Fuzz(func(t *testing.T, idx uint64, in []byte) {
		out, rounds, err := c.Open(idx, in)
		if err != nil {
			return
		}
		if rounds < MinRounds || rounds > MaxRounds || len(out) != len(in)-Overhead {
			t.Fatalf("Open = %d bytes, %d rounds for %d input bytes", len(out), rounds, len(in))
		}
		if again := c.Seal(idx, rounds, out); !bytes.Equal(again, in) {
			t.Fatal("Seal(Open(x)) != x")
		}
	})
}
