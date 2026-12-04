package cascade

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Golden vectors: they freeze format v2 of chunks (backup) and blocks
// (live), including the custom layer. If one of these tests fails, existing
// data no longer opens: do not change the expected values; add a new format
// version instead.

func seq(start byte) *[32]byte {
	var k [32]byte
	for i := range k {
		k[i] = start + byte(i)
	}
	return &k
}

func goldenCipher(t *testing.T) *Cipher {
	t.Helper()
	c, err := New(seq(0), seq(0xA0))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestGoldenSealChunk: chunk sealing is deterministic, so the exact output
// is pinned (index 3, 16 custom rounds, both final values).
func TestGoldenSealChunk(t *testing.T) {
	c := goldenCipher(t)
	p := []byte("Cryptr golden chunk v2")
	for _, tc := range []struct {
		final bool
		want  string
	}{
		{false, "f3d7006aabdb7f6342d7b4cc125bbdfc1bc18828eac97b8d31fdb62002bc36065d33046a4d0af71bfc629863451dd6043aaab0beb1c5aa5c"},
		{true, "8696a0938a9d4afae9c2d7f26293bd6a74928410e6c17b326927fd43a877ae12ffd17038bdc17fe15634796b57e9ea163a2326d9e20612e0"},
	} {
		got := c.SealChunk(3, tc.final, 16, p)
		if hex.EncodeToString(got) != tc.want {
			t.Errorf("SealChunk(final=%v) = %x\nwant %s", tc.final, got, tc.want)
		}
		back, err := c.OpenChunk(3, tc.final, unhex(t, tc.want))
		if err != nil || string(back) != string(p) {
			t.Errorf("OpenChunk(final=%v) = %q, %v", tc.final, back, err)
		}
		if _, err := c.OpenChunk(3, !tc.final, unhex(t, tc.want)); !errors.Is(err, ErrAuth) {
			t.Errorf("OpenChunk with the other final flag: %v", err)
		}
	}
}

// TestGoldenOpenBlock: blocks carry a random nonce, so fixed ciphertexts
// (sealed once with 12 rounds) must keep opening.
func TestGoldenOpenBlock(t *testing.T) {
	c := goldenCipher(t)
	for _, tc := range []struct {
		idx   uint64
		final bool
		ct    string
		want  string
	}{
		{5, false, "e871df00b704d90b3ffb7181e51976f5cea33612d5430aae8dafca5851a57cc3431116e4fc01d563c4e7c6917324811d02b444f68500206a54d99e21c4a4bcdac871240e47b573a369c0afdcc8099e6c3e1fb6860fc8e839db62b7", "Cryptr golden block v2, not final"},
		{6, true, "3cc4bb3b3f51dc65478409f0e7b99f92cdfb7fc9eea12d701398fdb85e69352d00d180f38d120ca0755bd085aec71979abce0b70a7662fedba7f0fff3dffc5c89f3aafb11fb9fd5d0b9b43a43d1ef205b19817599c6fb9", "Cryptr golden block v2, final"},
	} {
		got, err := c.OpenBlock(tc.idx, tc.final, unhex(t, tc.ct))
		if err != nil || string(got) != tc.want {
			t.Errorf("OpenBlock(%d, %v) = %q, %v; want %q", tc.idx, tc.final, got, err, tc.want)
		}
		if _, err := c.OpenBlock(tc.idx, !tc.final, unhex(t, tc.ct)); !errors.Is(err, ErrAuth) {
			t.Errorf("OpenBlock(%d) with the other final flag: %v", tc.idx, err)
		}
	}
}
