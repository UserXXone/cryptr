// Package livefs implements Cryptr's live mode: an encrypted folder whose
// files are read and written at random offsets through FUSE.
//
// This file holds the random-access encrypted file layer. A cipher file is
//
//	fileID[32] || block0 || block1 || ...
//
// where block i starts at HeaderLen + i*4154 and is cascade.SealBlock of up
// to 4096 plaintext bytes (r plaintext bytes -> r+58 cipher bytes). Every
// block but the last holds exactly 4096 plaintext bytes; the last holds
// 1..4096. An empty plaintext file is a 0-byte cipher file; a file of exactly
// HeaderLen bytes is also valid and means plaintext size 0.
package livefs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
)

// HeaderLen is the size of the random fileID at the start of a cipher file.
const HeaderLen = 32

const (
	blockSize       = 4096                              // plaintext bytes per block
	cipherBlockSize = blockSize + cascade.BlockOverhead // 4154
	// zeroStep bounds the zeros processed per step when filling a gap.
	zeroStep = 1 << 20
	// maxPlainSize is the largest plaintext size whose cipher size (and every
	// offset computed for it) fits in an int64.
	maxPlainSize = (math.MaxInt64 - HeaderLen) / cipherBlockSize * blockSize
)

// PlainSize returns the plaintext size stored in a cipher file of cipherSize
// bytes, or an error if no valid cipher file has that size.
func PlainSize(cipherSize int64) (int64, error) {
	if cipherSize == 0 {
		return 0, nil
	}
	if cipherSize < HeaderLen {
		return 0, fmt.Errorf("livefs: invalid cipher file size %d", cipherSize)
	}
	body := cipherSize - HeaderLen
	full, rem := body/cipherBlockSize, body%cipherBlockSize
	if rem > 0 && rem <= cascade.BlockOverhead {
		return 0, fmt.Errorf("livefs: invalid cipher file size %d", cipherSize)
	}
	ps := full * blockSize
	if rem > 0 {
		ps += rem - cascade.BlockOverhead
	}
	return ps, nil
}

// CipherSize is the inverse of PlainSize: the size of the cipher file holding
// plainSize plaintext bytes (0 for 0). plainSize must lie in [0, maxPlainSize];
// values <= 0 return 0.
func CipherSize(plainSize int64) int64 {
	if plainSize <= 0 {
		return 0
	}
	full, rem := plainSize/blockSize, plainSize%blockSize
	cs := HeaderLen + full*cipherBlockSize
	if rem > 0 {
		cs += rem + cascade.BlockOverhead
	}
	return cs
}

// blockOffset is the cipher-file offset of block idx.
func blockOffset(idx int64) int64 { return HeaderLen + idx*cipherBlockSize }

// Content is the plaintext view of one cipher file. All methods are safe for
// concurrent use; a single mutex serialises them. Content never closes the
// underlying *os.File, which stays owned by the caller.
type Content struct {
	mu                   sync.Mutex
	f                    *os.File
	master               [32]byte
	roundsMin, roundsMax int             // live rounds range per block write
	ciph                 *cascade.Cipher // nil while the cipher file is empty
}

// OpenContent wraps f, an *os.File opened for reading (and writing, for the
// mutating methods). It reads the fileID header if f is non-empty; it never
// writes. master is copied. Block writes use custom.RandomRounds(s.LiveRange()).
func OpenContent(f *os.File, master *[32]byte, s custom.Strength) (*Content, error) {
	if f == nil {
		return nil, errors.New("livefs: nil file")
	}
	if master == nil {
		return nil, errors.New("livefs: nil master key")
	}
	if v, err := custom.ParseStrength(s.String()); err != nil || v != s {
		return nil, fmt.Errorf("livefs: invalid strength %v", s)
	}
	c := &Content{f: f, master: *master}
	c.roundsMin, c.roundsMax = s.LiveRange()
	if _, err := c.state(); err != nil {
		return nil, err
	}
	return c, nil
}

// state returns the current plaintext size, derived from the cipher file's
// size, and keeps c.ciph in step with the header: dropped when the file is
// empty, loaded from disk when the file has a header we have not read yet.
// c.mu must be held.
func (c *Content) state() (int64, error) {
	fi, err := c.f.Stat()
	if err != nil {
		return 0, fmt.Errorf("livefs: stat: %w", err)
	}
	cs := fi.Size()
	ps, err := PlainSize(cs)
	if err != nil {
		return 0, err
	}
	if cs == 0 {
		c.ciph = nil
		return 0, nil
	}
	if c.ciph == nil {
		var id [HeaderLen]byte
		if _, err := c.f.ReadAt(id[:], 0); err != nil {
			return 0, fmt.Errorf("livefs: read header: %w", err)
		}
		ciph, err := cascade.New(&c.master, &id)
		if err != nil {
			return 0, err
		}
		c.ciph = ciph
	}
	return ps, nil
}

// ensureHeader writes a fresh random fileID if the cipher file is empty.
// Must follow state(). c.mu must be held.
func (c *Content) ensureHeader() error {
	if c.ciph != nil {
		return nil
	}
	var id [HeaderLen]byte
	if _, err := rand.Read(id[:]); err != nil {
		return fmt.Errorf("livefs: random fileID: %w", err)
	}
	ciph, err := cascade.New(&c.master, &id)
	if err != nil {
		return err
	}
	if _, err := c.f.WriteAt(id[:], 0); err != nil {
		_ = c.f.Truncate(0) // best effort: never leave a partial header
		return fmt.Errorf("livefs: write header: %w", err)
	}
	c.ciph = ciph
	return nil
}

// readBlock decrypts block idx, which holds n plaintext bytes.
func (c *Content) readBlock(idx, n int64) ([]byte, error) {
	ct := make([]byte, n+cascade.BlockOverhead)
	if _, err := c.f.ReadAt(ct, blockOffset(idx)); err != nil {
		return nil, fmt.Errorf("livefs: read block %d: %w", idx, err)
	}
	p, err := c.ciph.OpenBlock(uint64(idx), ct)
	if err != nil {
		return nil, fmt.Errorf("livefs: block %d: %w", idx, err)
	}
	if int64(len(p)) != n {
		return nil, fmt.Errorf("livefs: block %d: %w: length", idx, cascade.ErrAuth)
	}
	return p, nil
}

// writeBlock seals p as block idx under a fresh nonce and round count.
func (c *Content) writeBlock(idx int64, p []byte) error {
	ct, err := c.ciph.SealBlock(uint64(idx), custom.RandomRounds(c.roundsMin, c.roundsMax), p)
	if err != nil {
		return fmt.Errorf("livefs: seal block %d: %w", idx, err)
	}
	if _, err := c.f.WriteAt(ct, blockOffset(idx)); err != nil {
		return fmt.Errorf("livefs: write block %d: %w", idx, err)
	}
	return nil
}

// writeBlocks writes p at off into a file of plaintext size size. It needs
// size >= the start of off's block (every earlier block exists and is full);
// a gap between size and off inside that block reads back as zeros. It
// returns how many bytes of p were committed.
func (c *Content) writeBlocks(p []byte, off, size int64) (int, error) {
	end := off + int64(len(p))
	newSize := max(size, end)
	n := 0
	for idx := off / blockSize; idx*blockSize < end; idx++ {
		bStart := idx * blockSize
		newLen := min(blockSize, newSize-bStart)
		oldLen := min(blockSize, max(0, size-bStart))
		lo := max(off, bStart) - bStart
		hi := min(end, bStart+blockSize) - bStart
		src := p[bStart+lo-off : bStart+hi-off]

		buf := src
		if lo != 0 || hi != newLen { // partial block: read-modify-write
			buf = make([]byte, newLen)
			if oldLen > 0 {
				old, err := c.readBlock(idx, oldLen)
				if err != nil {
					return n, err
				}
				copy(buf, old)
			}
			copy(buf[lo:hi], src)
		}
		if err := c.writeBlock(idx, buf); err != nil {
			return n, err
		}
		n += len(src)
	}
	return n, nil
}

// zeroFill grows the plaintext from size to target with zeros, at most
// zeroStep bytes per step. The header must exist.
func (c *Content) zeroFill(size, target int64) error {
	if size >= target {
		return nil
	}
	zeros := make([]byte, min(target-size, zeroStep))
	for size < target {
		step := min(target-size, int64(len(zeros)))
		if _, err := c.writeBlocks(zeros[:step], size, size); err != nil {
			return err
		}
		size += step
	}
	return nil
}

// ReadAt implements io.ReaderAt over the plaintext. Blocks that fail to
// authenticate return an error wrapping cascade.ErrAuth.
func (c *Content) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("livefs: negative offset %d", off)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	size, err := c.state()
	if err != nil {
		return 0, err
	}
	if off >= size {
		return 0, io.EOF
	}
	want := min(int64(len(p)), size-off)
	end := off + want
	n := 0
	for idx := off / blockSize; idx*blockSize < end; idx++ {
		bStart := idx * blockSize
		b, err := c.readBlock(idx, min(blockSize, size-bStart))
		if err != nil {
			return n, err
		}
		lo := max(off, bStart) - bStart
		hi := min(end, bStart+blockSize) - bStart
		n += copy(p[n:], b[lo:hi])
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// WriteAt implements io.WriterAt over the plaintext. Writing past the end
// first fills the gap with encrypted zeros. Every touched block is
// re-encrypted under a fresh nonce.
func (c *Content) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("livefs: negative offset %d", off)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if off > maxPlainSize-int64(len(p)) {
		return 0, fmt.Errorf("livefs: write at %d+%d exceeds the maximum file size", off, len(p))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	size, err := c.state()
	if err != nil {
		return 0, err
	}
	if err := c.ensureHeader(); err != nil {
		return 0, err
	}
	// Complete every block before off's block; writeBlocks zero-fills the
	// rest of the gap inside that block.
	if bStart := off / blockSize * blockSize; size < bStart {
		if err := c.zeroFill(size, bStart); err != nil {
			return 0, err
		}
		size = bStart
	}
	return c.writeBlocks(p, off, size)
}

// Truncate sets the plaintext size to n, zero-filling when growing.
// Truncate(0) empties the cipher file; the next write draws a new fileID.
func (c *Content) Truncate(n int64) error {
	if n < 0 {
		return fmt.Errorf("livefs: negative size %d", n)
	}
	if n > maxPlainSize {
		return fmt.Errorf("livefs: size %d exceeds the maximum file size", n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	size, err := c.state()
	if err != nil {
		return err
	}
	switch {
	case n == size:
		return nil
	case n > size:
		if err := c.ensureHeader(); err != nil {
			return err
		}
		return c.zeroFill(size, n)
	case n == 0:
		if err := c.f.Truncate(0); err != nil {
			return fmt.Errorf("livefs: truncate: %w", err)
		}
		c.ciph = nil
		return nil
	}
	// Shrink. A cut inside a block re-encrypts the kept part in place first.
	if r := n % blockSize; r != 0 {
		idx := n / blockSize
		b, err := c.readBlock(idx, min(blockSize, size-idx*blockSize))
		if err != nil {
			return err
		}
		if err := c.writeBlock(idx, b[:r]); err != nil {
			return err
		}
	}
	if err := c.f.Truncate(CipherSize(n)); err != nil {
		return fmt.Errorf("livefs: truncate: %w", err)
	}
	return nil
}

// Size returns the current plaintext size, derived from the cipher file.
func (c *Content) Size() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state()
}
