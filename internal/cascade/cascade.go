// Package cascade glues Cryptr's three encryption layers around one unit of
// data (a backup chunk or a live block).
//
// Layer order: plaintext -> AES-256 (GCM or XAES-256-GCM) ->
// XChaCha20-Poly1305 -> custom (outermost). Opening peels them in the
// reverse order.
//
// Two nonce modes exist:
//   - Chunk (backup mode): nonces are deterministic, derived from the chunk
//     index and the final-chunk flag, so a given chunk is only ever sealed
//     once per key. Output: custom(xchacha(gcm(p))).
//   - Block (live mode): a random 24-byte nonce N is drawn per write and
//     stored in front, outside the custom layer. Output:
//     N[24] || custom(xchacha(xaes(p))). XAES-256-GCM takes the whole 192-bit
//     nonce, so random nonces stay safe however often a busy file (a
//     database) is rewritten; plain AES-GCM with 96-bit random nonces would
//     have to stop after about 2^32 writes per file. The final flag marks the
//     last block of a file, so cutting a file at a block boundary is detected.
//
// AAD: chunk fileID[32] || idx[8 BE] || final[1] (41 bytes); block
// fileID[32] || idx[8 BE] || final[1] || 'B' (42 bytes, the trailing 'B'
// separates the two domains).
//
// Every failure while opening returns an error satisfying
// errors.Is(err, ErrAuth). Neither Seal nor Open modifies its input slice.
package cascade

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/keys"
)

const (
	// ChunkOverhead is the ciphertext expansion of a chunk: GCM tag (16) +
	// Poly1305 tag (16) + custom layer (2).
	ChunkOverhead = 34
	// BlockOverhead is the expansion of a block: ChunkOverhead + 24-byte nonce.
	BlockOverhead = 58
)

const nonceSize = chacha20poly1305.NonceSizeX // 24

// ErrAuth is returned (wrapped) for any failure to open: wrong key, wrong
// position, tampering, truncation.
var ErrAuth = errors.New("cascade: authentication failed")

// Cipher seals and opens chunks and blocks for a single file.
type Cipher struct {
	fileID [32]byte
	gcm    cipher.AEAD // chunks
	xa     *xaes       // blocks
	xcc    cipher.AEAD
	cus    *custom.Cipher
}

// New derives the three subkeys from master and fileID and builds the layers.
func New(master *[32]byte, fileID *[32]byte) (*Cipher, error) {
	ka, kc, kx := keys.FileKeys(master, fileID)
	blk, err := aes.NewCipher(ka[:])
	if err != nil {
		return nil, fmt.Errorf("cascade: aes: %w", err)
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("cascade: gcm: %w", err)
	}
	kxa := keys.FileKey(master, fileID, keys.InfoXAES)
	xa, err := newXAES(kxa[:])
	if err != nil {
		return nil, fmt.Errorf("cascade: xaes: %w", err)
	}
	x, err := chacha20poly1305.NewX(kc[:])
	if err != nil {
		return nil, fmt.Errorf("cascade: xchacha: %w", err)
	}
	return &Cipher{fileID: *fileID, gcm: g, xa: xa, xcc: x, cus: custom.New(kx)}, nil
}

// chunkAAD is fileID || idx[8 BE] || final[1] (41 bytes).
func (c *Cipher) chunkAAD(idx uint64, final bool) []byte {
	a := make([]byte, 0, 42)
	a = append(a, c.fileID[:]...)
	a = binary.BigEndian.AppendUint64(a, idx)
	if final {
		return append(a, 1)
	}
	return append(a, 0)
}

// blockAAD is fileID || idx[8 BE] || final[1] || 'B' (42 bytes).
func (c *Cipher) blockAAD(idx uint64, final bool) []byte {
	return append(c.chunkAAD(idx, final), 'B')
}

func chunkNonce(idx uint64, final bool, size int) []byte {
	n := make([]byte, size)
	binary.BigEndian.PutUint64(n, idx)
	if final {
		n[8] = 1
	}
	return n
}

// SealChunk encrypts one backup chunk with deterministic nonces. rounds must
// lie in [custom.MinRounds, custom.MaxRounds]; anything else is a programmer
// error and panics.
func (c *Cipher) SealChunk(idx uint64, final bool, rounds int, p []byte) []byte {
	if rounds < custom.MinRounds || rounds > custom.MaxRounds {
		panic(fmt.Sprintf("cascade: rounds %d outside [%d, %d]", rounds, custom.MinRounds, custom.MaxRounds))
	}
	aad := c.chunkAAD(idx, final)
	in := c.gcm.Seal(nil, chunkNonce(idx, final, c.gcm.NonceSize()), p, aad)
	mid := c.xcc.Seal(nil, chunkNonce(idx, final, c.xcc.NonceSize()), in, aad)
	return c.cus.Seal(idx, rounds, mid)
}

// OpenChunk reverses SealChunk. All failures satisfy errors.Is(err, ErrAuth).
func (c *Cipher) OpenChunk(idx uint64, final bool, ct []byte) ([]byte, error) {
	if len(ct) < ChunkOverhead {
		return nil, fmt.Errorf("%w: chunk too short", ErrAuth)
	}
	mid, _, err := c.cus.Open(idx, ct)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	aad := c.chunkAAD(idx, final)
	in, err := c.xcc.Open(nil, chunkNonce(idx, final, c.xcc.NonceSize()), mid, aad)
	if err != nil {
		return nil, ErrAuth
	}
	p, err := c.gcm.Open(nil, chunkNonce(idx, final, c.gcm.NonceSize()), in, aad)
	if err != nil {
		return nil, ErrAuth
	}
	return p, nil
}

// SealBlock encrypts one live block under a fresh random nonce, which is
// stored first in the output. final must be true exactly for the last block
// of the file. It returns an error (rather than panicking) if rounds lies
// outside [custom.MinRounds, custom.MaxRounds] or the random source fails.
func (c *Cipher) SealBlock(idx uint64, final bool, rounds int, p []byte) ([]byte, error) {
	if rounds < custom.MinRounds || rounds > custom.MaxRounds {
		return nil, fmt.Errorf("cascade: rounds %d outside [%d, %d]", rounds, custom.MinRounds, custom.MaxRounds)
	}
	var n [nonceSize]byte
	if _, err := rand.Read(n[:]); err != nil {
		return nil, fmt.Errorf("cascade: random nonce: %w", err)
	}
	aad := c.blockAAD(idx, final)
	in, err := c.xa.seal(nil, n[:], p, aad)
	if err != nil {
		return nil, fmt.Errorf("cascade: xaes: %w", err)
	}
	mid := c.xcc.Seal(nil, n[:], in, aad)
	body := c.cus.Seal(idx, rounds, mid)
	out := make([]byte, 0, nonceSize+len(body))
	out = append(out, n[:]...)
	return append(out, body...), nil
}

// OpenBlock reverses SealBlock; idx and final must match the seal. All
// failures satisfy errors.Is(err, ErrAuth).
func (c *Cipher) OpenBlock(idx uint64, final bool, ct []byte) ([]byte, error) {
	if len(ct) < BlockOverhead {
		return nil, fmt.Errorf("%w: block too short", ErrAuth)
	}
	n := ct[:nonceSize]
	mid, _, err := c.cus.Open(idx, ct[nonceSize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	aad := c.blockAAD(idx, final)
	in, err := c.xcc.Open(nil, n, mid, aad)
	if err != nil {
		return nil, ErrAuth
	}
	p, err := c.xa.open(nil, n, in, aad)
	if err != nil {
		return nil, ErrAuth
	}
	return p, nil
}
