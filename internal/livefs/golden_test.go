package livefs

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/UserXXone/cryptr/internal/custom"
)

// Golden vectors: they freeze format v1 of the encrypted folder (cipher
// files, dir IV files, encrypted names). If one of these tests fails,
// existing folders no longer open: do not change the expected values; add a
// new format version instead. The dir IV file and the names were also
// checked against an independent implementation (Python, pyca/cryptography).

func goldenMaster() *[32]byte {
	var m [32]byte
	for i := range m {
		m[i] = byte(i)
	}
	return &m
}

// TestGoldenCipherFile: testdata/golden-v1.cipher (fileID, a full non-final
// block and a final 100-byte block) must read back.
func TestGoldenCipherFile(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "golden-v1.cipher"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := OpenContent(f, goldenMaster(), custom.Fast)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, 4096+100)
	for i := range want {
		want[i] = byte(i*13 + 5)
	}
	if got := readAll(t, c); !bytes.Equal(got, want) {
		t.Fatalf("golden cipher file reads back wrong (len %d, first diff %d)", len(got), firstDiff(got, want))
	}
}

// TestGoldenDirIV: a fixed dir IV file (strength byte Medium) opens to a
// known IV, under a name fixed by the key.
func TestGoldenDirIV(t *testing.T) {
	n := NewNames(goldenMaster())
	if got := n.DirIVName(); got != "GW5csb_HQ51ozekD" {
		t.Fatalf("DirIVName = %q", got)
	}
	dir := t.TempDir()
	data, _ := hex.DecodeString("3fc6642fa7975d7b6c9b821cc923e8edb41e32663c12df86039893a75b2969444fb5a97003daa517635a3529bbe4f3d1743d852ef026015b5a")
	if err := os.WriteFile(filepath.Join(dir, n.DirIVName()), data, 0o600); err != nil {
		t.Fatal(err)
	}
	iv, extra, err := n.ReadDirIV(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(iv[:]) != "21dab9891745635d82f579deca39e812" || !bytes.Equal(extra, []byte{byte(custom.Medium)}) {
		t.Fatalf("dir IV %x, extra %v", iv, extra)
	}
}

// TestGoldenName: name encryption is deterministic per dir IV.
func TestGoldenName(t *testing.T) {
	n := NewNames(goldenMaster())
	var iv [16]byte
	for i := range iv {
		iv[i] = 0x10 + byte(i)
	}
	const want = "bcIKCD4DrL_mnVZ5qpyickHermqChtwkbzmqjBYIaw"
	got, err := n.Encrypt(iv, "golden-name.txt")
	if err != nil || got != want {
		t.Fatalf("Encrypt = %q, %v; want %q", got, err, want)
	}
	if back, err := n.Decrypt(iv, want); err != nil || back != "golden-name.txt" {
		t.Fatalf("Decrypt = %q, %v", back, err)
	}
}
