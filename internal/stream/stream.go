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
// inner plaintext. Memory use is a couple of chunks.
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
	min, max := s.BackupRange()
	rounds := custom.RandomRounds(min, max)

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
	buf := make([]byte, ChunkSize)
	for i := int64(0); i < nChunks; i++ {
		n := padTo - i*ChunkSize
		if n > ChunkSize {
			n = ChunkSize
		}
		if _, err := io.ReadFull(inner, buf[:n]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		ct := c.SealChunk(uint64(i), i == nChunks-1, rounds, buf[:n])
		if _, err := dst.Write(ct); err != nil {
			return err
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
// and returning io.EOF only after the final chunk verified.
type plainReader struct {
	src     io.Reader
	c       *cascade.Cipher
	cur     []byte // raw chunk awaiting classification
	nxt     []byte // lookahead buffer
	curLen  int
	idx     uint64
	plain   []byte
	off     int
	done    bool
	err     error
	started bool
}

func (r *plainReader) readRaw(buf []byte) (int, error) {
	n, err := io.ReadFull(r.src, buf)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		err = nil
	}
	return n, err
}

func (r *plainReader) load() error {
	if !r.started {
		r.started = true
		n, err := r.readRaw(r.cur)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: no chunks", ErrFormat)
		}
		r.curLen = n
	}
	var nn int
	final := true
	if r.curLen == rawChunk {
		var err error
		nn, err = r.readRaw(r.nxt)
		if err != nil {
			return err
		}
		final = nn == 0
	}
	pt, err := r.c.OpenChunk(r.idx, final, r.cur[:r.curLen])
	if err != nil {
		return err
	}
	r.idx++
	r.plain, r.off = pt, 0
	if final {
		r.done = true
	} else {
		r.cur, r.nxt = r.nxt, r.cur
		r.curLen = nn
	}
	return nil
}

func (r *plainReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for r.off >= len(r.plain) {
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
	n := copy(p, r.plain[r.off:])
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
	pr := &plainReader{src: src, c: c, cur: make([]byte, rawChunk), nxt: make([]byte, rawChunk)}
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
