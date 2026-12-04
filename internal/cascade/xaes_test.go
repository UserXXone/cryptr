package cascade

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

// TestXAESVectors are the test vectors of https://c2sp.org/XAES-256-GCM.
func TestXAESVectors(t *testing.T) {
	for _, v := range []struct{ key, k1, aad, want string }{
		{"0101010101010101010101010101010101010101010101010101010101010101", "e531954aca063d5b8d9c47a47d4cc6f0", "",
			"ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		{"0303030303030303030303030303030303030303030303030303030303030303", "23810ec50edb99f374409466ed1f4b7b", "c2sp.org/XAES-256-GCM",
			"986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	} {
		key, _ := hex.DecodeString(v.key)
		x, err := newXAES(key)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(x.k1[:]); got != v.k1 {
			t.Errorf("K1 = %s, want %s", got, v.k1)
		}
		nonce := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
		ct, err := x.seal(nil, nonce, []byte("XAES-256-GCM"), []byte(v.aad))
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(ct); got != v.want {
			t.Errorf("ciphertext = %s, want %s", got, v.want)
		}
		pt, err := x.open(nil, nonce, ct, []byte(v.aad))
		if err != nil || string(pt) != "XAES-256-GCM" {
			t.Errorf("open = %q, %v", pt, err)
		}
		ct[0] ^= 1
		if _, err := x.open(nil, nonce, ct, []byte(v.aad)); err == nil {
			t.Error("tampered ciphertext opened")
		}
	}
}

// TestXAESAccumulated is the spec's accumulated randomized test (10 000
// iterations): key, nonce, plaintext and AAD read from a SHAKE-128 stream,
// the ciphertexts hashed with a second SHAKE-128.
func TestXAESAccumulated(t *testing.T) {
	rng, hash := sha3.NewSHAKE128(), sha3.NewSHAKE128()
	read := func(n int) []byte {
		b := make([]byte, n)
		rng.Read(b)
		return b
	}
	for range 10000 {
		key, nonce := read(32), read(24)
		pt := read(int(read(1)[0]))
		aad := read(int(read(1)[0]))
		x, err := newXAES(key)
		if err != nil {
			t.Fatal(err)
		}
		ct, err := x.seal(nil, nonce, pt, aad)
		if err != nil {
			t.Fatal(err)
		}
		hash.Write(ct)
		if back, err := x.open(nil, nonce, ct, aad); err != nil || !bytes.Equal(back, pt) {
			t.Fatal("round trip failed")
		}
	}
	sum := make([]byte, 32)
	hash.Read(sum)
	const want = "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939"
	if got := hex.EncodeToString(sum); got != want {
		t.Fatalf("accumulated hash = %s, want %s", got, want)
	}
}
