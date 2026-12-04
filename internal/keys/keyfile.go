// Package keys manages the master key (wrapped in a password-protected
// keyfile) and derives subkeys from it.
package keys

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Params are the Argon2id cost parameters used to wrap the master key.
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// DefaultParams: m=256 MiB, t=4, p=4.
var DefaultParams = Params{MemoryKiB: 262144, Time: 4, Threads: 4}

// ErrWrongPassword is returned when the keyfile cannot be opened with the
// given password (or the keyfile is corrupted).
var ErrWrongPassword = errors.New("keys: wrong password or corrupted keyfile")

const (
	saltLen    = 32
	paramsLen  = 9
	nonceLen   = chacha20poly1305.NonceSizeX
	masterLen  = 32
	keyfileLen = saltLen + paramsLen + nonceLen + masterLen + chacha20poly1305.Overhead // 113

	infoParams = "cryptr/v1/params"

	// Sanity limits applied to params decoded from an untrusted keyfile.
	maxMemoryKiB = 4194304 // 4 GiB
	maxTime      = 64
)

func (p Params) validate() error {
	switch {
	case p.Threads < 1:
		return errors.New("keys: invalid keyfile params: threads < 1")
	case p.Time < 1 || p.Time > maxTime:
		return fmt.Errorf("keys: invalid keyfile params: time must be in [1, %d]", maxTime)
	case p.MemoryKiB < 8*uint32(p.Threads):
		return errors.New("keys: invalid keyfile params: memory < 8*threads KiB")
	case p.MemoryKiB > maxMemoryKiB:
		return fmt.Errorf("keys: invalid keyfile params: memory > %d KiB", maxMemoryKiB)
	}
	return nil
}

func (p Params) encode() [paramsLen]byte {
	var b [paramsLen]byte
	binary.BigEndian.PutUint32(b[0:4], p.MemoryKiB)
	binary.BigEndian.PutUint32(b[4:8], p.Time)
	b[8] = p.Threads
	return b
}

func decodeParams(b []byte) Params {
	return Params{
		MemoryKiB: binary.BigEndian.Uint32(b[0:4]),
		Time:      binary.BigEndian.Uint32(b[4:8]),
		Threads:   b[8],
	}
}

// paramsMask is a salt-derived pad so the stored params carry no constant bytes.
func paramsMask(salt []byte) [paramsLen]byte {
	k := hkdfKey(salt, nil, infoParams)
	var m [paramsLen]byte
	copy(m[:], k[:paramsLen])
	return m
}

// NewMaster returns a fresh 32-byte master key from crypto/rand.
func NewMaster() (*[32]byte, error) {
	var m [32]byte
	if _, err := rand.Read(m[:]); err != nil {
		return nil, err
	}
	return &m, nil
}

// WrapMaster encrypts master under a key derived from password with Argon2id.
// Layout: salt[32] | params[9] XOR mask | nonce[24] | AEAD(master), 113 bytes.
func WrapMaster(master *[32]byte, password []byte, p Params) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	out := make([]byte, saltLen+paramsLen+nonceLen, keyfileLen)
	salt := out[:saltLen]
	nonce := out[saltLen+paramsLen:]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	plain := p.encode()
	mask := paramsMask(salt)
	for i := range plain {
		out[saltLen+i] = plain[i] ^ mask[i]
	}
	wrapKey := argon2.IDKey(password, salt, p.Time, p.MemoryKiB, p.Threads, 32)
	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, salt...), plain[:]...)
	return aead.Seal(out, nonce, master[:], aad), nil
}

// UnwrapMaster recovers the master key from a keyfile.
func UnwrapMaster(keyfile []byte, password []byte) (*[32]byte, error) {
	if len(keyfile) != keyfileLen {
		return nil, fmt.Errorf("keys: keyfile has length %d, want %d", len(keyfile), keyfileLen)
	}
	salt := keyfile[:saltLen]
	masked := keyfile[saltLen : saltLen+paramsLen]
	nonce := keyfile[saltLen+paramsLen : saltLen+paramsLen+nonceLen]
	ct := keyfile[saltLen+paramsLen+nonceLen:]

	mask := paramsMask(salt)
	var plain [paramsLen]byte
	for i := range plain {
		plain[i] = masked[i] ^ mask[i]
	}
	p := decodeParams(plain[:])
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrWrongPassword, err)
	}
	wrapKey := argon2.IDKey(password, salt, p.Time, p.MemoryKiB, p.Threads, 32)
	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte{}, salt...), plain[:]...)
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrWrongPassword
	}
	var m [32]byte
	copy(m[:], pt)
	return &m, nil
}
