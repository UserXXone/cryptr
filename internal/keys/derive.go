package keys

import (
	"crypto/sha256"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	infoAES    = "cryptr/v1/aes"
	infoChaCha = "cryptr/v1/chacha"
	infoCustom = "cryptr/v1/custom"
	// InfoXAES derives the AES key of live blocks (XAES-256-GCM), kept apart
	// from the AES-GCM key of backup chunks.
	InfoXAES = "cryptr/v2/xaes"
)

// hkdfKey derives 32 bytes with HKDF-SHA-256.
func hkdfKey(ikm, salt []byte, info string) [32]byte {
	var out [32]byte
	// HKDF-SHA-256 can produce up to 8160 bytes; 32 never fails.
	if _, err := io.ReadFull(hkdf.New(sha256.New, ikm, salt, []byte(info)), out[:]); err != nil {
		panic("keys: hkdf: " + err.Error())
	}
	return out
}

// FileKeys derives the three per-file layer keys from the master key and the
// file's random ID.
func FileKeys(master *[32]byte, fileID *[32]byte) (aes, chacha, custom [32]byte) {
	aes = hkdfKey(master[:], fileID[:], infoAES)
	chacha = hkdfKey(master[:], fileID[:], infoChaCha)
	custom = hkdfKey(master[:], fileID[:], infoCustom)
	return
}

// FileKey derives one more per-file key for the given info string.
func FileKey(master *[32]byte, fileID *[32]byte, info string) [32]byte {
	return hkdfKey(master[:], fileID[:], info)
}

// VolumeKey derives a per-volume key (no salt) for the given info string.
func VolumeKey(master *[32]byte, info string) [32]byte {
	return hkdfKey(master[:], nil, info)
}
