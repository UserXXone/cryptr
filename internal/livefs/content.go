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
//
// A cipher file whose size no valid file can have (a crash tore an append)
// is damaged: Content shows its readable part, the whole blocks before the
// torn bytes, with the last of them accepted under either final flag, plus
// one more byte for the torn tail. Reading that byte fails (EIO, wrapping
// cascade.ErrAuth), so a damaged file always ends in an error, never early;
// reads of blocks that fail to open fail as in any file, and every change
// but truncating to zero is refused until cryptr repair (Repair) fixes it.
package livefs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"syscall"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/par"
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

// ErrDamaged is returned for changes to a damaged cipher file (see
// salvageSize); it wraps EIO.
var ErrDamaged = fmt.Errorf("livefs: damaged cipher file (run cryptr repair): %w: %w", cascade.ErrAuth, syscall.EIO)

// maxBatch is the most blocks read or written in one system call (1 MiB of
// plaintext). The blocks of a batch are sealed or opened in parallel.
const maxBatch = 256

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

// salvageSize is the plaintext size Content shows for a cipher file of
// cipherSize bytes, and whether the file is damaged (no valid cipher file has
// that size). A damaged file shows its whole blocks before the torn bytes: a
// file with an incomplete header shows as empty.
func salvageSize(cipherSize int64) (size int64, damaged bool) {
	if ps, err := PlainSize(cipherSize); err == nil {
		return ps, false
	}
	if cipherSize <= HeaderLen {
		return 0, true
	}
	return (cipherSize - HeaderLen) / cipherBlockSize * blockSize, true
}

// shownSize is the plaintext size a cipher file of cipherSize bytes shows:
// for a damaged file one byte past its readable part (see Content).
func shownSize(cipherSize int64) int64 {
	if size, damaged := salvageSize(cipherSize); damaged {
		return size + 1
	}
	ps, _ := PlainSize(cipherSize)
	return ps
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
	damaged              bool            // the size is invalid; see salvageSize

	// writeHook, if set, replaces f.WriteAt for block writes. Only tests set
	// it, to make a write fail part-way as a full disk or a file-size limit
	// would.
	writeHook func(p []byte, off int64) (int, error)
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
	if !s.Valid() {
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
// size (for a damaged file, its readable part: see salvageSize), sets
// c.damaged, and keeps c.ciph in step with the header: dropped when the file
// has no complete header, loaded from disk when the file has a header we
// have not read yet. c.mu must be held.
func (c *Content) state() (int64, error) {
	fi, err := c.f.Stat()
	if err != nil {
		return 0, fmt.Errorf("livefs: stat: %w", err)
	}
	cs := fi.Size()
	ps, damaged := salvageSize(cs)
	c.damaged = damaged
	if cs <= HeaderLen {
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

// abandonHeader undoes newHeader after a failed first write: the file goes
// back to empty (best effort).
func (c *Content) abandonHeader() {
	_ = c.f.Truncate(0)
	c.ciph = nil
}

// readBlock decrypts block idx of a file of plaintext size size.
func (c *Content) readBlock(idx, size int64) ([]byte, error) {
	pts, err := c.readBlocks(idx, 1, size)
	if err != nil {
		return nil, err
	}
	return pts[0], nil
}

// readBlocks decrypts the n blocks from first on of a file of plaintext size
// size, with one read and in parallel. If a block fails to open, the blocks
// before it are returned with the error.
func (c *Content) readBlocks(first, n, size int64) ([][]byte, error) {
	last := first + n - 1
	lo, hi := blockOffset(first), blockOffset(last)+blockLen(last, size)+cascade.BlockOverhead
	ct := make([]byte, hi-lo)
	if err := c.readFull(ct, lo); err != nil {
		if n == 1 {
			return nil, fmt.Errorf("livefs: read block %d: %w", first, err)
		}
		return nil, fmt.Errorf("livefs: read blocks %d..%d: %w", first, last, err)
	}
	pts := make([][]byte, n)
	errs := make([]error, n)
	par.Do(int(n), func(j int) error {
		idx := first + int64(j)
		o := int64(j) * cipherBlockSize
		pts[j], errs[j] = c.openBlock(idx, size, ct[o:o+blockLen(idx, size)+cascade.BlockOverhead])
		return nil
	})
	for j, err := range errs {
		if err != nil {
			return pts[:j], err
		}
	}
	return pts, nil
}

// openBlock decrypts ct, the cipher bytes of block idx of a file of
// plaintext size size. In a damaged file the last readable block may have
// been re-sealed as non-final before the crash, so it opens under either flag.
func (c *Content) openBlock(idx, size int64, ct []byte) ([]byte, error) {
	final := idx == lastBlock(size)
	p, err := c.ciph.OpenBlock(uint64(idx), final, ct)
	if err != nil && final && c.damaged {
		p, err = c.ciph.OpenBlock(uint64(idx), false, ct)
	}
	if err != nil {
		return nil, fmt.Errorf("livefs: block %d: %w", idx, err)
	}
	if int64(len(p)) != blockLen(idx, size) {
		return nil, fmt.Errorf("livefs: block %d: %w: length", idx, cascade.ErrAuth)
	}
	return p, nil
}

// writeBlock seals p as block idx under a fresh nonce and round count. hdr,
// if non-nil, is a new file's header and is written in the same call, in
// front of block 0.
func (c *Content) writeBlock(idx int64, final bool, p, hdr []byte) error {
	finalIdx := int64(-1)
	if final {
		finalIdx = idx
	}
	_, err := c.writeBlocks(idx, [][]byte{p}, finalIdx, hdr)
	return err
}

// writeBlocks seals bufs[j] as block first+j, in parallel, each under a
// fresh nonce and round count, with final set for block finalIdx only, and
// writes them with one write call. hdr, if non-nil, is a new file's header
// and goes in front of block 0 (first must be 0). Every block but the last
// must be full. It returns how many blocks were written completely.
func (c *Content) writeBlocks(first int64, bufs [][]byte, finalIdx int64, hdr []byte) (int, error) {
	cts := make([][]byte, len(bufs))
	err := par.Do(len(bufs), func(j int) error {
		idx := first + int64(j)
		ct, err := c.ciph.SealBlock(uint64(idx), idx == finalIdx, custom.RandomRounds(c.roundsMin, c.roundsMax), bufs[j])
		if err != nil {
			return fmt.Errorf("livefs: seal block %d: %w", idx, err)
		}
		cts[j] = ct
		return nil
	})
	if err != nil {
		return 0, err
	}
	total := len(hdr)
	for _, ct := range cts {
		total += len(ct)
	}
	out := append(make([]byte, 0, total), hdr...)
	for _, ct := range cts {
		out = append(out, ct...)
	}
	off := blockOffset(first)
	if hdr != nil {
		off = 0
	}
	write := c.f.WriteAt
	if c.writeHook != nil {
		write = c.writeHook
	}
	if w, err := write(out, off); err != nil {
		done, rem := 0, w-len(hdr)
		for _, ct := range cts {
			if rem < len(ct) {
				break
			}
			rem -= len(ct)
			done++
		}
		if len(bufs) == 1 {
			return done, fmt.Errorf("livefs: write block %d: %w", first, err)
		}
		return done, fmt.Errorf("livefs: write blocks %d..%d: %w", first, first+int64(len(bufs))-1, err)
	}
	return len(bufs), nil
}

// blocksAfter is blockAfter for the n blocks from first on, in parallel.
// carried[j] is how many bytes of p block first+j carries.
func (c *Content) blocksAfter(first, n int64, p []byte, off, size int64) (bufs [][]byte, carried []int, err error) {
	bufs, carried = make([][]byte, n), make([]int, n)
	err = par.Do(int(n), func(j int) error {
		var err error
		bufs[j], carried[j], err = c.blockAfter(first+int64(j), p, off, size, nil)
		return err
	})
	return bufs, carried, err
}

// blockAfter returns the plaintext block idx holds once p is written at off
// into a file of plaintext size size (bytes in [size, off) become zeros), and
// how many bytes of p it carries. old, if non-nil, is the block's current
// plaintext; otherwise the block is read when its old bytes are needed.
func (c *Content) blockAfter(idx int64, p []byte, off, size int64, old []byte) ([]byte, int, error) {
	end := off + int64(len(p))
	bStart := idx * blockSize
	newLen := blockLen(idx, max(size, end))
	pLo, pHi := max(off, bStart), min(end, bStart+newLen) // part of p in this block
	carried := int(max(0, pHi-pLo))
	switch {
	case pLo == bStart && pHi == bStart+newLen: // p covers the whole block
		return p[pLo-off : pHi-off], carried, nil
	case carried == 0 && blockLen(idx, size) == 0: // new block entirely in the gap
		return zeroBlock[:newLen], 0, nil
	}
	// Read-modify-write (or a re-seal with a new final flag).
	buf := make([]byte, newLen)
	if blockLen(idx, size) > 0 {
		if old == nil {
			var err error
			if old, err = c.readBlock(idx, size); err != nil {
				return nil, 0, err
			}
		}
		copy(buf, old)
	}
	if carried > 0 {
		copy(buf[pLo-bStart:], p[pLo-off:pHi-off])
	}
	return buf, carried, nil
}

// writeRange writes p at off into a file of plaintext size size; bytes in
// [size, off) become zeros, and the new size is max(size, off+len(p)). Every
// block whose content or final flag changes is re-sealed. hdr is newHeader's
// result (non-nil only when size == 0). Callers ensure off+len(p) > 0.
//
// A write inside the file re-seals its blocks in place and returns how many
// bytes of p were committed. A write that grows the file goes through grow,
// which commits all of p or, on error, nothing.
func (c *Content) writeRange(hdr, p []byte, off, size int64) (int, error) {
	end := off + int64(len(p))
	if end > size {
		return c.grow(hdr, p, off, size)
	}
	n := 0
	last := lastBlock(end)
	for b := off / blockSize; b <= last; b += maxBatch {
		k := min(maxBatch, last-b+1)
		bufs, carried, err := c.blocksAfter(b, k, p, off, size)
		if err != nil {
			return n, err
		}
		done, err := c.writeBlocks(b, bufs, lastBlock(size), nil)
		for _, cr := range carried[:done] {
			n += cr
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// grow is writeRange for a write that ends past the current size. The old
// last block must become non-final (or longer), and until that happens the
// file on disk still reads as its old self. So the blocks past the old end
// are written first, then the old blocks p overwrites, and the old last
// block last of all, maxBatch blocks at a time. If any step fails, the
// file is cut back to its old size and the old last block, if it was
// touched, re-sealed as final from its kept plaintext (best effort); the
// error is returned with 0 bytes written.
func (c *Content) grow(hdr, p []byte, off, size int64) (int, error) {
	end := off + int64(len(p))
	newLast := lastBlock(end)
	oldLast := int64(-1) // no old blocks
	var oldTail, lastBuf []byte
	if size > 0 {
		oldLast = lastBlock(size)
		// Kept for the rollback. If the block cannot be read (damaged), p
		// may still replace it whole; blockAfter fails if it needs it.
		oldTail, _ = c.readBlock(oldLast, size)
		var err error
		if lastBuf, _, err = c.blockAfter(oldLast, p, off, size, oldTail); err != nil {
			return 0, err // nothing written yet
		}
	}
	touched := false // the old last block has been (partly) overwritten
	err := func() error {
		for b := oldLast + 1; b <= newLast; b += maxBatch {
			k := min(maxBatch, newLast-b+1)
			bufs, _, err := c.blocksAfter(b, k, p, off, size)
			if err != nil {
				return err
			}
			var h []byte
			if b == 0 {
				h = hdr
			}
			if _, err := c.writeBlocks(b, bufs, newLast, h); err != nil {
				return err
			}
		}
		for b := max(0, min(off/blockSize, oldLast)); b < oldLast; b += maxBatch {
			k := min(maxBatch, oldLast-b)
			bufs, _, err := c.blocksAfter(b, k, p, off, size)
			if err != nil {
				return err
			}
			if _, err := c.writeBlocks(b, bufs, -1, nil); err != nil {
				return err
			}
		}
		if oldLast >= 0 {
			touched = true
			return c.writeBlock(oldLast, oldLast == newLast, lastBuf, nil)
		}
		return nil
	}()
	if err != nil {
		if size == 0 {
			c.abandonHeader()
		} else {
			_ = c.f.Truncate(CipherSize(size))
			if touched && oldTail != nil {
				_ = c.writeBlock(oldLast, true, oldTail, nil)
			}
		}
		return 0, err
	}
	return len(p), nil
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
	if c.damaged && off+int64(len(p)) > size {
		// The read reaches the torn tail: give the readable part, then fail.
		k := 0
		if off < size {
			var err error
			if k, err = c.readRange(p[:size-off], off, size); err != nil {
				return k, err
			}
		}
		return k, ErrDamaged
	}
	if off >= size {
		return 0, io.EOF
	}
	n, err := c.readRange(p, off, size)
	if err == nil && n < len(p) {
		err = io.EOF
	}
	return n, err
}

// readRange reads p at off < size from a file of plaintext size size, up to
// the end of the file. c.mu must be held.
func (c *Content) readRange(p []byte, off, size int64) (int, error) {
	end := off + min(int64(len(p)), size-off)
	n := 0
	last := (end - 1) / blockSize
	for b := off / blockSize; b <= last; b += maxBatch {
		pts, err := c.readBlocks(b, min(maxBatch, last-b+1), size)
		for j, pt := range pts {
			bStart := (b + int64(j)) * blockSize
			lo := max(off, bStart) - bStart
			hi := min(end, bStart+blockSize) - bStart
			n += copy(p[n:], pt[lo:hi])
		}
		if err != nil {
			return n, err
		}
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
	if c.damaged {
		return 0, ErrDamaged
	}
	hdr, err := c.newHeader()
	if err != nil {
		return 0, err
	}
	return c.writeRange(hdr, p, off, size)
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
	case n == 0:
		if err := c.f.Truncate(0); err != nil {
			return fmt.Errorf("livefs: truncate: %w", err)
		}
		c.ciph, c.damaged = nil, false
		return nil
	case c.damaged:
		return ErrDamaged
	case n == size:
		return nil
	case n > size:
		hdr, err := c.newHeader()
		if err != nil {
			return err
		}
		_, err = c.writeRange(hdr, nil, n, size) // rolls back on error
		return err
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

// Damaged reports whether the cipher file has a size no valid file can have
// (see salvageSize). Only truncating to zero, or Repair, fixes it.
func (c *Content) Damaged() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.state(); err != nil {
		return false, err
	}
	return c.damaged, nil
}

// Size returns the current plaintext size, derived from the cipher file; a
// damaged file shows one byte past its readable part.
func (c *Content) Size() (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	size, err := c.state()
	if c.damaged {
		size++
	}
	return size, err
}
