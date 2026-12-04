package cascade

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Golden vectors: they freeze format v1 of chunks (backup) and blocks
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
	p := []byte("Cryptr golden chunk v1")
	for _, tc := range []struct {
		final bool
		want  string
	}{
		{false, "6f5f8769888be96745d9be23489cbd48676a0ec97b327bd798879bc1094fd6427970bd570d2e8bdcacc5042c96aaf2eb0e51f9b5c15055c3"},
		{true, "e960de2ef17f90a6f097a5e3febabd6339bbd1bde6c47bae29c7701ba64d1c532436cd075c15c8869a100ba73c9581c7f62774d947611477"},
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
		{5, false, "8e9b34c8ea387b4b859b3a13056cb94df5a52f99052f4df99840f765d1de27aaa07563ef420194dc0b5d723abe43f0fe843ed70ebba9d2f7d4a2ec2d79e6b64a0fa7cde28eb93bdb2b18a29ec8de306d51cec03ef03ca987ae64d2", "Cryptr golden block v1, not final"},
		{6, true, "8e9859ae4306e2c36c4292192c46252f4048d5fadfc1272ea59523c227caa22d5e0509c658b91ff10bfa5fe1bd98887ed4ebc842936619088529171df62b3b1b7b24db6c2afd8f25d4ea392104d24c05007825db5632c0", "Cryptr golden block v1, final"},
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
