package cascade

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// xaesNonceSize is the nonce size of XAES-256-GCM.
const xaesNonceSize = 24

// xaes is XAES-256-GCM (https://c2sp.org/XAES-256-GCM): AES-256-GCM with a
// 192-bit nonce. The first 96 bits of the nonce derive a fresh AES-256 key
// (NIST SP 800-108r1 counter-mode KDF with CMAC-AES-256), the last 96 bits
// are the GCM nonce under that key. Random 192-bit nonces can be used for
// practically any number of messages, where plain AES-GCM with random 96-bit
// nonces must stop after about 2^32 messages per key.
type xaes struct {
	b  cipher.Block
	k1 [aes.BlockSize]byte // CMAC subkey K1
}

func newXAES(key []byte) (*xaes, error) {
	if len(key) != 32 {
		return nil, errors.New("cascade: xaes: key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	x := &xaes{b: b}
	b.Encrypt(x.k1[:], x.k1[:]) // L = AES-256_K(0^128)
	msb := x.k1[0] >> 7
	for i := 0; i < len(x.k1)-1; i++ {
		x.k1[i] = x.k1[i]<<1 | x.k1[i+1]>>7
	}
	x.k1[len(x.k1)-1] = x.k1[len(x.k1)-1]<<1 ^ msb*0x87
	return x, nil
}

// derive returns the AES-256-GCM instance for nonce[:12].
func (x *xaes) derive(nonce []byte) (cipher.AEAD, error) {
	var m1, m2 [aes.BlockSize]byte
	m1[1], m2[1] = 1, 2
	m1[2], m2[2] = 'X', 'X'
	copy(m1[4:], nonce[:12])
	copy(m2[4:], nonce[:12])
	var kx [32]byte
	for i := range m1 {
		m1[i] ^= x.k1[i]
		m2[i] ^= x.k1[i]
	}
	x.b.Encrypt(kx[:16], m1[:])
	x.b.Encrypt(kx[16:], m2[:])
	b, err := aes.NewCipher(kx[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// seal appends the XAES-256-GCM sealing of p to dst. nonce is 24 bytes.
func (x *xaes) seal(dst, nonce, p, aad []byte) ([]byte, error) {
	g, err := x.derive(nonce)
	if err != nil {
		return nil, err
	}
	return g.Seal(dst, nonce[12:xaesNonceSize], p, aad), nil
}

// open reverses seal.
func (x *xaes) open(dst, nonce, ct, aad []byte) ([]byte, error) {
	g, err := x.derive(nonce)
	if err != nil {
		return nil, err
	}
	return g.Open(dst, nonce[12:xaesNonceSize], ct, aad)
}
