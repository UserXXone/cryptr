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
// 1..4096. The last block is sealed with final=true and every other block
// with final=false, so cutting the file at a block boundary is detected.
//
// An empty plaintext file is a 0-byte cipher file. The header is written in
// the same write as block 0, so a header-only (32-byte) file is invalid.
//
// What the layout cannot detect: rolling a single block back to an older
// ciphertext of the same block (same fileID, index and final flag).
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
	// maxPlainSize is the largest plaintext size whose cipher size (and every
	// offset computed for it) fits in an int64.
	maxPlainSize = (math.MaxInt64 - HeaderLen) / cipherBlockSize * blockSize
)

// zeroBlock is the plaintext of a gap block. Read-only.
var zeroBlock [blockSize]byte

// PlainSize returns the plaintext size stored in a cipher file of cipherSize
// bytes, or an error if no valid cipher file has that size.
func PlainSize(cipherSize int64) (int64, error) {
	if cipherSize == 0 {
		return 0, nil
	}
	if cipherSize <= HeaderLen { // negative, partial or header-only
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

// lastBlock is the index of the last block of a file of plaintext size
// size > 0.
func lastBlock(size int64) int64 { return (size - 1) / blockSize }

// blockLen is the plaintext length of block idx in a file of plaintext size
// size (0 if the block does not exist).
func blockLen(idx, size int64) int64 { return min(blockSize, max(0, size-idx*blockSize)) }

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

// readFull reads exactly len(p) cipher bytes at off. A short read means the
// file is shorter than its size said (changed underneath us): it is reported
// as an authentication failure, never as io.EOF, so callers cannot mistake
// it for end of file.
func (c *Content) readFull(p []byte, off int64) error {
	_, err := c.f.ReadAt(p, off)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("%w: cipher file shorter than expected", cascade.ErrAuth)
	}
	return err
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
		if err := c.readFull(id[:], 0); err != nil {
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

// newHeader prepares a fresh random fileID if the cipher file is empty and
// returns the header bytes to write together with block 0 (nil if the file
// already has a header). Must follow state(). c.mu must be held.
func (c *Content) newHeader() ([]byte, error) {
	if c.ciph != nil {
		return nil, nil
	}
	var id [HeaderLen]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("livefs: random fileID: %w", err)
	}
	ciph, err := cascade.New(&c.master, &id)
	if err != nil {
		return nil, err
	}
	c.ciph = ciph
	return id[:], nil
}

// abandonHeader undoes newHeader after a failed first write that committed
// nothing: the file goes back to empty (best effort).
func (c *Content) abandonHeader() {
	_ = c.f.Truncate(0)
	c.ciph = nil
}

// readBlock decrypts block idx of a file of plaintext size size.
func (c *Content) readBlock(idx, size int64) ([]byte, error) {
	n := blockLen(idx, size)
	ct := make([]byte, n+cascade.BlockOverhead)
	if err := c.readFull(ct, blockOffset(idx)); err != nil {
		return nil, fmt.Errorf("livefs: read block %d: %w", idx, err)
	}
	p, err := c.ciph.OpenBlock(uint64(idx), idx == lastBlock(size), ct)
	if err != nil {
		return nil, fmt.Errorf("livefs: block %d: %w", idx, err)
	}
	if int64(len(p)) != n {
		return nil, fmt.Errorf("livefs: block %d: %w: length", idx, cascade.ErrAuth)
	}
	return p, nil
}

// writeBlock seals p as block idx under a fresh nonce and round count. hdr,
// if non-nil, is a new file's header and is written in the same call, in
// front of block 0.
func (c *Content) writeBlock(idx int64, final bool, p, hdr []byte) error {
	ct, err := c.ciph.SealBlock(uint64(idx), final, custom.RandomRounds(c.roundsMin, c.roundsMax), p)
	if err != nil {
		return fmt.Errorf("livefs: seal block %d: %w", idx, err)
	}
	off := blockOffset(idx)
	if hdr != nil {
		ct = append(append(make([]byte, 0, len(hdr)+len(ct)), hdr...), ct...)
		off = 0
	}
	if _, err := c.f.WriteAt(ct, off); err != nil {
		return fmt.Errorf("livefs: write block %d: %w", idx, err)
	}
	return nil
}

// writeRange writes p at off into a file of plaintext size size; bytes in
// [size, off) become zeros, and the new size is max(size, off+len(p)). Every
// block whose content or final flag changes is re-sealed: when the file
// grows past its old last block, that block is re-sealed as non-final. Gap
// blocks are processed one block at a time. hdr is newHeader's result
// (non-nil only when size == 0). It returns how many bytes of p were
// committed. Callers ensure off+len(p) > 0.
func (c *Content) writeRange(hdr, p []byte, off, size int64) (int, error) {
	end := off + int64(len(p))
	newSize := max(size, end)
	first := off / blockSize
	if newSize > size {
		if size == 0 {
			first = 0 // the whole gap from the start
		} else {
			first = min(first, lastBlock(size)) // extend or re-seal the old last block
		}
	}
	newLast := lastBlock(newSize)
	n := 0
	for idx := first; idx <= lastBlock(end); idx++ {
		bStart := idx * blockSize
		newLen := blockLen(idx, newSize)
		pLo, pHi := max(off, bStart), min(end, bStart+newLen) // part of p in this block
		var buf []byte
		switch {
		case pLo == bStart && pHi == bStart+newLen: // p covers the whole block
			buf = p[pLo-off : pHi-off]
		case pLo >= pHi && blockLen(idx, size) == 0: // new block entirely in the gap
			buf = zeroBlock[:newLen]
		default: // read-modify-write (or re-seal with a new final flag)
			buf = make([]byte, newLen)
			if blockLen(idx, size) > 0 {
				old, err := c.readBlock(idx, size)
				if err != nil {
					return n, err
				}
				copy(buf, old)
			}
			if pLo < pHi {
				copy(buf[pLo-bStart:], p[pLo-off:pHi-off])
			}
		}
		var h []byte
		if idx == 0 {
			h = hdr
		}
		if err := c.writeBlock(idx, idx == newLast, buf, h); err != nil {
			return n, err
		}
		if pLo < pHi {
			n += int(pHi - pLo)
		}
	}
	return n, nil
}

// ReadAt implements io.ReaderAt over the plaintext. Blocks that fail to
// authenticate, and a cipher file shorter than its size implies, return an
// error wrapping cascade.ErrAuth.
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
	end := off + min(int64(len(p)), size-off)
	n := 0
	for idx := off / blockSize; idx*blockSize < end; idx++ {
		bStart := idx * blockSize
		b, err := c.readBlock(idx, size)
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
	hdr, err := c.newHeader()
	if err != nil {
		return 0, err
	}
	n, err := c.writeRange(hdr, p, off, size)
	if err != nil && hdr != nil && n == 0 {
		c.abandonHeader()
	}
	return n, err
}

// Truncate sets the plaintext size to n, zero-filling when growing.
// Truncate(0) leaves a 0-byte cipher file; the next write draws a new fileID.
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
	case n == 0:
		if err := c.f.Truncate(0); err != nil {
			return fmt.Errorf("livefs: truncate: %w", err)
		}
		c.ciph = nil
		return nil
	case n > size:
		hdr, err := c.newHeader()
		if err != nil {
			return err
		}
		if _, err := c.writeRange(hdr, nil, n, size); err != nil {
			if hdr != nil {
				c.abandonHeader()
			}
			return err
		}
		return nil
	}
	// Shrink: decrypt the new last block, cut it to its new length (a no-op
	// at a block boundary), re-seal it in place as final, then cut the file.
	idx := lastBlock(n)
	b, err := c.readBlock(idx, size)
	if err != nil {
		return err
	}
	if err := c.writeBlock(idx, true, b[:blockLen(idx, n)], nil); err != nil {
		return err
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
