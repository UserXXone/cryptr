// Package textenc turns bytes into long text made of letters, digits and
// symbols (keyed base-85) and back, streaming.
//
// Every 4 bytes (big-endian uint32) become 5 digits in base 85, most
// significant first; a final group of k in {1,2,3} bytes becomes k+1 digits.
// Digit d is written as the character a[d] of a per-volume shuffled alphabet.
package textenc

import (
	"errors"
	"io"

	"golang.org/x/crypto/chacha20"
)

// ErrInvalidText is returned (wrapped or bare) for text that is not valid
// encoder output.
var ErrInvalidText = errors.New("textenc: invalid text")

const maxUint32 = 1<<32 - 1

// baseSet returns printable ASCII 33..126 minus " ' \ ` , ; < > & (85 chars).
func baseSet() [85]byte {
	var s [85]byte
	n := 0
	for c := byte(33); c <= 126; c++ {
		switch c {
		case '"', '\'', '\\', '`', ',', ';', '<', '>', '&':
			continue
		}
		s[n] = c
		n++
	}
	return s
}

// Alphabet returns the base set permuted by a Fisher-Yates shuffle driven by
// a ChaCha20 keystream keyed with volumeKey (zero nonce).
func Alphabet(volumeKey [32]byte) [85]byte {
	a := baseSet()
	var nonce [chacha20.NonceSize]byte
	c, err := chacha20.NewUnauthenticatedCipher(volumeKey[:], nonce[:])
	if err != nil {
		panic("textenc: " + err.Error()) // sizes are fixed; cannot happen
	}
	var buf [256]byte
	pos := len(buf)
	next := func() byte {
		if pos == len(buf) {
			for i := range buf {
				buf[i] = 0
			}
			c.XORKeyStream(buf[:], buf[:])
			pos = 0
		}
		b := buf[pos]
		pos++
		return b
	}
	for i := len(a) - 1; i > 0; i-- {
		bound := i + 1
		limit := 256 - 256%bound // reject bytes >= limit for an unbiased index
		var b byte
		for {
			b = next()
			if int(b) < limit {
				break
			}
		}
		j := int(b) % bound
		a[i], a[j] = a[j], a[i]
	}
	return a
}

// EncodedLen returns the number of characters produced for n input bytes.
func EncodedLen(n int64) int64 {
	l := 5 * (n / 4)
	if r := n % 4; r > 0 {
		l += r + 1
	}
	return l
}

type encoder struct {
	w    io.Writer
	a    [85]byte
	part [4]byte
	np   int
	err  error
}

// NewEncoder returns a WriteCloser that writes the text form of everything
// written to it to w. Close flushes the final partial group; it does not
// close w.
func NewEncoder(w io.Writer, a *[85]byte) io.WriteCloser {
	return &encoder{w: w, a: *a}
}

func (e *encoder) group(v uint32, out []byte) {
	for i := 4; i >= 0; i-- {
		out[i] = e.a[v%85]
		v /= 85
	}
}

func (e *encoder) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	total := len(p)
	var chunk [5 * 512]byte
	n := 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		_, err := e.w.Write(chunk[:n])
		n = 0
		return err
	}
	for _, b := range p {
		e.part[e.np] = b
		e.np++
		if e.np < 4 {
			continue
		}
		v := uint32(e.part[0])<<24 | uint32(e.part[1])<<16 | uint32(e.part[2])<<8 | uint32(e.part[3])
		e.np = 0
		e.group(v, chunk[n:n+5])
		n += 5
		if n == len(chunk) {
			if err := flush(); err != nil {
				e.err = err
				return 0, err
			}
		}
	}
	if err := flush(); err != nil {
		e.err = err
		return 0, err
	}
	return total, nil
}

func (e *encoder) Close() error {
	if e.err != nil {
		return e.err
	}
	if e.np == 0 {
		return nil
	}
	var v uint32
	for i := 0; i < 4; i++ {
		v <<= 8
		if i < e.np {
			v |= uint32(e.part[i])
		}
	}
	var out [5]byte
	e.group(v, out[:])
	_, err := e.w.Write(out[:e.np+1])
	e.np = 0
	if err != nil {
		e.err = err
	}
	return err
}

type decoder struct {
	r      io.Reader
	rev    [256]int8 // -1 invalid, -2 whitespace, else digit
	in     [4096]byte
	digits [5]byte
	nd     int
	out    []byte // pending decoded bytes
	outBuf [4096 + 4]byte
	err    error // sticky
}

// NewDecoder returns a Reader that decodes text produced by an Encoder using
// the same alphabet. ASCII whitespace is ignored. It returns io.EOF only after
// validating the tail.
func NewDecoder(r io.Reader, a *[85]byte) io.Reader {
	d := &decoder{r: r}
	for i := range d.rev {
		d.rev[i] = -1
	}
	for _, c := range []byte(" \t\n\r\v\f") {
		d.rev[c] = -2
	}
	for i, c := range a {
		d.rev[c] = int8(i)
	}
	return d
}

func (d *decoder) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(d.out) == 0 {
		if d.err != nil {
			return 0, d.err
		}
		d.fill()
	}
	n := copy(p, d.out)
	d.out = d.out[n:]
	return n, nil
}

// fill reads one block and decodes it into d.out, or sets d.err.
func (d *decoder) fill() {
	n, rerr := d.r.Read(d.in[:])
	buf := d.outBuf[:0]
	for _, c := range d.in[:n] {
		v := d.rev[c]
		if v == -2 {
			continue
		}
		if v < 0 {
			d.err = ErrInvalidText
			d.out = nil
			return
		}
		d.digits[d.nd] = byte(v)
		d.nd++
		if d.nd == 5 {
			x, ok := d.value()
			if !ok {
				d.err = ErrInvalidText
				d.out = nil
				return
			}
			buf = append(buf, byte(x>>24), byte(x>>16), byte(x>>8), byte(x))
			d.nd = 0
		}
	}
	d.out = buf
	if rerr == nil {
		return
	}
	if rerr != io.EOF {
		d.err = rerr
		return
	}
	// Validate and flush the tail.
	if d.nd == 0 {
		d.err = io.EOF
		return
	}
	if d.nd == 1 {
		d.err = ErrInvalidText
		d.out = nil
		return
	}
	m := d.nd
	for i := m; i < 5; i++ {
		d.digits[i] = 84
	}
	x, ok := d.value()
	if !ok {
		d.err = ErrInvalidText
		d.out = nil
		return
	}
	d.nd = 0
	d.out = append(d.out, []byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)}[:m-1]...)
	d.err = io.EOF
}

func (d *decoder) value() (uint32, bool) {
	var x uint64
	for _, g := range d.digits {
		x = x*85 + uint64(g)
	}
	if x > maxUint32 {
		return 0, false
	}
	return uint32(x), true
}
