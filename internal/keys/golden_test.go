package keys

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Golden vectors: they freeze the key file and key derivation (unchanged since v1; format v2 adds the XAES key) (key file layout, Argon2id use,
// HKDF salts and info strings). If one of these tests fails, existing key
// files or data no longer open: do not change the expected values; add a new
// format version instead. The values were also checked against an
// independent implementation (Python, pyca/cryptography: HKDF-SHA-256,
// Argon2id, HChaCha20 + ChaCha20-Poly1305).

// seq returns the 32 bytes start, start+1, ...
func seq(start byte) [32]byte {
	var k [32]byte
	for i := range k {
		k[i] = start + byte(i)
	}
	return k
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// goldenKeyfile wraps seq(0) with the password "golden password" and the
// fast parameters m=64 KiB, t=1, p=1.
const goldenKeyfile = "3109f63858aa96dc27942720ccff594d68ac2d18ca74add34fa9b4965b81a177af11317a800300a52c97efd966fb539dab82c167b4768dd42f7a0bfb41b365aa08000825afe44d1139c6ff1870cbaa75498d197a2c544ac755cb1d21d511d18af01f8d7c7637c023bc3a5a04d539ffc673"

func TestGoldenKeyfile(t *testing.T) {
	kf := unhex(t, goldenKeyfile)
	if len(kf) != 113 {
		t.Fatalf("golden key file has %d bytes", len(kf))
	}
	m, err := UnwrapMaster(kf, []byte("golden password"))
	if err != nil {
		t.Fatal(err)
	}
	if *m != seq(0) {
		t.Fatalf("master = %x", *m)
	}
	if _, err := UnwrapMaster(kf, []byte("golden passwore")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
}

func TestGoldenFileKeys(t *testing.T) {
	master, fileID := seq(0), seq(0xA0)
	a, c, x := FileKeys(&master, &fileID)
	for _, tc := range []struct {
		name string
		got  [32]byte
		want string
	}{
		{"aes", a, "fb590654bdbb2f2301c6c4356146ec243921ba78fc78b759f8d70723e01fdad3"},
		{"chacha", c, "988db9ccfb0960fd939303176938a753bc60a17db5eb852c4d3847ecb538fa4f"},
		{"custom", x, "13f8a10497bec29cbe4073a5f527308d3a2761d0e132afcf85c6297346923f96"},
	} {
		if hex.EncodeToString(tc.got[:]) != tc.want {
			t.Errorf("%s key = %x, want %s", tc.name, tc.got, tc.want)
		}
	}
}

func TestGoldenXAESKey(t *testing.T) {
	master, fileID := seq(0), seq(0xA0)
	got := FileKey(&master, &fileID, InfoXAES)
	if want := "f0b248549f841f909c25ea619786c4136f0a2f969fe27e184ffd37962349f57e"; hex.EncodeToString(got[:]) != want {
		t.Errorf("xaes key = %x, want %s", got, want)
	}
}

func TestGoldenVolumeKeys(t *testing.T) {
	master := seq(0)
	for info, want := range map[string]string{
		"cryptr/v1/alphabet":  "20168427fc09b14e27b1a5951b65911a92fcc65fa1ce8987668fea7b257a3f26",
		"cryptr/v1/names-mac": "aea22c530339b746fb14d3108f6619e5a1359374f29714609ef3dfd45820396f",
		"cryptr/v1/names-enc": "27f0294353a64cb58f96511f7ae3af5ac8c65b9c2bb01ec2a3df5485defb0527",
		"cryptr/v1/diriv":     "d262083cf3560eabf19e92d4431709cbae07c52b49a803a8976b80a40047843a",
	} {
		if got := VolumeKey(&master, info); hex.EncodeToString(got[:]) != want {
			t.Errorf("VolumeKey(%q) = %x, want %s", info, got, want)
		}
	}
}
