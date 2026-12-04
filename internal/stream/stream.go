// Package stream implements the binary backup format of one sealed file:
// fileID[32] followed by authenticated chunks carrying an inner header,
// the content and hidden zero padding.
package stream

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"time"

	"crypto/rand"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/custom"
	"github.com/UserXXone/cryptr/internal/par"
)

// Meta is the file metadata stored in the inner header.
type Meta struct {
	Name    string
	Mode    fs.FileMode
	ModTime time.Time
	Size    int64
}

const (
	version  = 2 // format v2: custom layer v2
	rawChunk = ChunkSize + cascade.ChunkOverhead
)

// ErrFormat is returned for structurally invalid streams.
var ErrFormat = errors.New("stream: invalid format")

// contentReader yields exactly size bytes from src and verifies src has no more.
type contentReader struct {
	src    io.Reader
	remain int64
	probed bool
}

// probe verifies, once, that src has no data beyond the declared size.
func (c *contentReader) probe() error {
	if c.probed {
		return nil
	}
	c.probed = true
	var b [1]byte
	n, err := io.ReadFull(c.src, b[:])
	if n > 0 {
		return errors.New("stream: source longer than declared size")
	}
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}

func (c *contentReader) Read(p []byte) (int, error) {
	if c.remain == 0 {
		if err := c.probe(); err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.remain {
		p = p[:c.remain]
	}
	n, err := c.src.Read(p)
	c.remain -= int64(n)
	if err == io.EOF {
		if c.remain > 0 {
			return n, errors.New("stream: source shorter than declared size")
		}
		c.probed = true
		return n, io.EOF
	}
	return n, err
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// Seal writes the sealed stream for meta/src to dst, padded to padTo bytes of
// inner plaintext. Chunks are sealed par.Workers() at a time, in parallel;
// memory use is about two chunks per worker.
func Seal(dst io.Writer, master *[32]byte, meta Meta, src io.Reader, padTo int64, s custom.Strength) error {
	if len(meta.Name) > 65535 {
		return errors.New("stream: name too long")
	}
	if meta.Size < 0 {
		return errors.New("stream: negative size")
	}
	hdr := make([]byte, 0, fixedHeader+len(meta.Name))
	hdr = append(hdr, version)
	hdr = binary.BigEndian.AppendUint64(hdr, uint64(meta.Size))
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(meta.Mode))
	hdr = binary.BigEndian.AppendUint64(hdr, uint64(meta.ModTime.UnixNano()))
	hdr = binary.BigEndian.AppendUint16(hdr, uint16(len(meta.Name)))
	hdr = append(hdr, meta.Name...)
	if meta.Size > padTo-int64(len(hdr)) {
		return errors.New("stream: padTo smaller than header plus content")
	}

	var fileID [32]byte
	if _, err := rand.Read(fileID[:]); err != nil {
		return err
	}
	c, err := cascade.New(master, &fileID)
	if err != nil {
		return err
	}
	lo, hi := s.BackupRange()
	rounds := custom.RandomRounds(lo, hi)

	if _, err := dst.Write(fileID[:]); err != nil {
		return err
	}
	cr := &contentReader{src: src, remain: meta.Size}
	inner := io.LimitReader(io.MultiReader(
		bytesReader(hdr),
		cr,
		zeroReader{},
	), padTo)

	nChunks := (padTo + ChunkSize - 1) / ChunkSize
	if nChunks == 0 {
		nChunks = 1
	}
	w := int64(par.Workers())
	bufs := make([][]byte, w)
	for j := range bufs {
		bufs[j] = make([]byte, ChunkSize)
	}
	cts := make([][]byte, w)
	for first := int64(0); first < nChunks; first += w {
		k := min(w, nChunks-first)
		for j := range k {
			i := first + j
			n := min(ChunkSize, padTo-i*ChunkSize)
			if _, err := io.ReadFull(inner, bufs[j][:n]); err != nil {
				if err == io.EOF {
					err = io.ErrUnexpectedEOF
				}
				return err
			}
			bufs[j] = bufs[j][:n]
		}
		par.Do(int(k), func(j int) error {
			i := first + int64(j)
			cts[j] = c.SealChunk(uint64(i), i == nChunks-1, rounds, bufs[j])
			return nil
		})
		for j := range k {
			if _, err := dst.Write(cts[j]); err != nil {
				return err
			}
			bufs[j] = bufs[j][:cap(bufs[j])]
		}
	}
	// With no padding the content reader is never read past its last byte.
	return cr.probe()
}

type sliceReader struct {
	b []byte
}

func bytesReader(b []byte) io.Reader { return &sliceReader{b} }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// plainReader yields the decrypted plaintext stream, authenticating each chunk
// and returning io.EOF only after the final chunk verified. It opens chunks in
// batches, in parallel; the first batch is one chunk (enough for the header),
// later ones grow to par.Workers().
type plainReader struct {
	src     io.Reader
	c       *cascade.Cipher
	carry   []byte // raw chunk read ahead and not opened yet (nil: none)
	idx     uint64
	batch   int      // chunks to open in the next load
	pts     [][]byte // opened chunks not fully returned yet
	off     int      // read offset in pts[0]
	done    bool
	err     error
	started bool
}

func (r *plainReader) readRaw() ([]byte, error) {
	buf := make([]byte, rawChunk)
	n, err := io.ReadFull(r.src, buf)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		err = nil
	}
	return buf[:n], err
}

// load opens the next batch of chunks. A chunk is final when it is shorter
// than a full chunk or nothing follows it.
func (r *plainReader) load() error {
	if !r.started {
		r.started = true
		first, err := r.readRaw()
		if err != nil {
			return err
		}
		if len(first) == 0 {
			return fmt.Errorf("%w: no chunks", ErrFormat)
		}
		r.carry, r.batch = first, 1
	}
	var raws [][]byte
	var finals []bool
	for len(raws) < r.batch && r.carry != nil {
		cur := r.carry
		r.carry = nil
		final := true
		if len(cur) == rawChunk {
			next, err := r.readRaw()
			if err != nil {
				return err
			}
			if len(next) > 0 {
				final, r.carry = false, next
			}
		}
		raws, finals = append(raws, cur), append(finals, final)
	}
	pts := make([][]byte, len(raws))
	err := par.Do(len(raws), func(j int) error {
		var err error
		pts[j], err = r.c.OpenChunk(r.idx+uint64(j), finals[j], raws[j])
		return err
	})
	if err != nil {
		return err
	}
	r.idx += uint64(len(raws))
	r.pts, r.off = pts, 0
	r.done = finals[len(finals)-1]
	r.batch = min(2*r.batch, par.Workers())
	return nil
}

func (r *plainReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.pts) == 0 || r.off >= len(r.pts[0]) {
		if len(r.pts) > 0 {
			r.pts, r.off = r.pts[1:], 0
			continue
		}
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			r.err = io.EOF
			return 0, io.EOF
		}
		if err := r.load(); err != nil {
			r.err = err
			return 0, err
		}
	}
	n := copy(p, r.pts[0][r.off:])
	r.off += n
	return n, nil
}

type openReader struct {
	pr     *plainReader
	remain int64
	err    error
}

func (o *openReader) Read(p []byte) (int, error) {
	if o.err != nil {
		return 0, o.err
	}
	if o.remain > 0 {
		if int64(len(p)) > o.remain {
			p = p[:o.remain]
		}
		n, err := o.pr.Read(p)
		o.remain -= int64(n)
		if err == io.EOF {
			err = fmt.Errorf("%w: content truncated", ErrFormat)
		}
		if err != nil {
			o.err = err
		}
		return n, err
	}
	// Content delivered; authenticate the remaining chunks (padding).
	var scratch [4096]byte
	for {
		_, err := o.pr.Read(scratch[:])
		if err != nil {
			o.err = err
			return 0, err
		}
	}
}

// Open authenticates and parses the header, then returns a reader that yields
// exactly Meta.Size content bytes and io.EOF only after the whole stream
// (including padding) has been authenticated.
func Open(src io.Reader, master *[32]byte) (Meta, io.Reader, error) {
	var fileID [32]byte
	if _, err := io.ReadFull(src, fileID[:]); err != nil {
		return Meta{}, nil, fmt.Errorf("%w: reading file id: %v", ErrFormat, err)
	}
	c, err := cascade.New(master, &fileID)
	if err != nil {
		return Meta{}, nil, err
	}
	pr := &plainReader{src: src, c: c}
	var h [fixedHeader]byte
	if _, err := io.ReadFull(pr, h[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = fmt.Errorf("%w: short header", ErrFormat)
		}
		return Meta{}, nil, err
	}
	if h[0] != version {
		return Meta{}, nil, fmt.Errorf("%w: unsupported version %d", ErrFormat, h[0])
	}
	size := binary.BigEndian.Uint64(h[1:9])
	if size > 1<<63-1 {
		return Meta{}, nil, fmt.Errorf("%w: bad size", ErrFormat)
	}
	meta := Meta{
		Mode:    fs.FileMode(binary.BigEndian.Uint32(h[9:13])),
		ModTime: time.Unix(0, int64(binary.BigEndian.Uint64(h[13:21]))),
		Size:    int64(size),
	}
	name := make([]byte, binary.BigEndian.Uint16(h[21:23]))
	if _, err := io.ReadFull(pr, name); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = fmt.Errorf("%w: short header", ErrFormat)
		}
		return Meta{}, nil, err
	}
	meta.Name = string(name)
	return meta, &openReader{pr: pr, remain: meta.Size}, nil
}
