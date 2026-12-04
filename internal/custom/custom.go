// Package custom is Cryptr's own keyed byte transformation: the outermost of
// the three encryption layers, keyed independently of the AES-256-GCM and
// XChaCha20-Poly1305 layers beneath it.
//
// Seal whitens the input with a keyed ChaCha20 keystream, applies a chosen
// number of rounds, and hides the round count as two masked bytes inserted at
// keyed positions. The output is two bytes longer than the input.
//
// A round works on the input as little-endian 64-bit words (the last len%8
// bytes, the tail, byte by byte): a keyed byte substitution and a keyed odd
// multiplication on every word, a forward pass that chains every word into
// the next, and a backward pass that chains every word into the one before.
// The chains run 8 bytes per step, which is what makes the layer fast.
//
// The layer gives no authentication; integrity comes from the AEAD layers
// underneath. It uses table lookups and is not constant-time: its input is
// already AEAD ciphertext and a timing leak can only expose its own key.
package custom

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"golang.org/x/crypto/chacha20"
)

// Round counts Open accepts, so a chunk sealed at any Strength opens without
// knowing the strength.
const MinRounds, MaxRounds = 8, 4096

// Overhead is the number of bytes Seal adds: the masked round count.
const Overhead = 2

// Strength selects the ranges per-file and per-block round counts are drawn from.
type Strength uint8

const (
	Fast Strength = iota
	Medium
	Ultra
)

// strengths is indexed by Strength. Every range lies within [MinRounds, MaxRounds].
var strengths = [...]struct {
	name                 string
	backupMin, backupMax int
	liveMin, liveMax     int
}{
	Fast:   {"fast", 16, 64, 8, 16},
	Medium: {"medium", 64, 256, 16, 32},
	Ultra:  {"ultra", 16, 4096, 16, 64},
}

// ParseStrength parses "fast", "medium" or "ultra".
func ParseStrength(s string) (Strength, error) {
	for i, v := range strengths {
		if v.name == s {
			return Strength(i), nil
		}
	}
	return 0, fmt.Errorf("unknown strength %q (want fast, medium or ultra)", s)
}

// String returns the name ParseStrength accepts.
func (s Strength) String() string {
	if int(s) < len(strengths) {
		return strengths[s].name
	}
	return fmt.Sprintf("Strength(%d)", uint8(s))
}

// BackupRange is the inclusive range of rounds used per file in backup mode.
func (s Strength) BackupRange() (min, max int) {
	s.mustBeValid()
	return strengths[s].backupMin, strengths[s].backupMax
}

// LiveRange is the inclusive range of rounds used per block write in live mode.
func (s Strength) LiveRange() (min, max int) {
	s.mustBeValid()
	return strengths[s].liveMin, strengths[s].liveMax
}

// Valid reports whether s is one of Fast, Medium or Ultra.
func (s Strength) Valid() bool { return int(s) < len(strengths) }

func (s Strength) mustBeValid() {
	if !s.Valid() {
		panic(fmt.Sprintf("custom: invalid %v", s))
	}
}

// RandomRounds returns a uniformly random round count in [min, max] (both
// inclusive), drawn from crypto/rand.
func RandomRounds(min, max int) int {
	if min > max {
		panic(fmt.Sprintf("custom: RandomRounds(%d, %d): empty range", min, max))
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)-int64(min)+1))
	if err != nil {
		panic("custom: crypto/rand: " + err.Error())
	}
	return min + int(n.Int64())
}

var (
	errShort  = errors.New("custom: input too short")
	errRounds = errors.New("custom: round count out of range (wrong key or corrupted data)")
)

// Nonce tags keep the three ChaCha20 keystreams under one key apart.
const (
	tagTables byte = 0x02 // all-zero nonce: S, T and the multipliers, once per key
	tagWhiten byte = 0xFE // per call: whitening of the whole input
	tagParams byte = 0xFF // per call: mask, insertion seeds, round keys
)

// Rotation amounts of the forward and backward chains.
const rotF, rotB = 23, 41

// Cipher is the custom layer under one key. It only reads its fields after
// New, so it is safe for concurrent use.
type Cipher struct {
	key  [32]byte
	s    [256]byte // keyed substitution
	sInv [256]byte // inverse of s
	t    [256]byte // second keyed permutation, chains the tail bytes
	// Odd keyed multipliers of the forward and backward passes, and their
	// inverses modulo 2^64.
	mF, mFInv, mB, mBInv uint64
}

// New derives the cipher's tables from key.
func New(key [32]byte) *Cipher {
	c := &Cipher{key: key}
	ks := c.stream(tagTables, 0)
	c.s = permutation(ks)
	c.t = permutation(ks)
	for i, v := range c.s {
		c.sInv[v] = byte(i)
	}
	var m [16]byte
	ks.XORKeyStream(m[:], m[:])
	c.mF = binary.LittleEndian.Uint64(m[0:]) | 1
	c.mB = binary.LittleEndian.Uint64(m[8:]) | 1
	c.mFInv, c.mBInv = inverse(c.mF), inverse(c.mB)
	return c
}

// inverse returns the inverse of the odd number m modulo 2^64 (Newton's
// iteration; each step doubles the number of correct low bits).
func inverse(m uint64) uint64 {
	x := m // correct to 3 bits for odd m
	for range 5 {
		x *= 2 - m*x
	}
	return x
}

// Seal transforms in under chunk/block index idx with the given number of
// rounds and returns len(in)+Overhead bytes; in is not modified. It panics if
// rounds is outside [1, 65535]; Open only accepts [MinRounds, MaxRounds].
func (c *Cipher) Seal(idx uint64, rounds int, in []byte) []byte {
	if rounds < 1 || rounds > 0xFFFF {
		panic(fmt.Sprintf("custom: Seal: rounds %d outside [1, 65535]", rounds))
	}
	n := len(in)
	out := make([]byte, n+Overhead)
	body := out[:n]
	c.stream(tagWhiten, idx).XORKeyStream(body, in) // whitens and copies in

	ks, mask, p1, p2 := c.params(idx)
	for _, k := range roundKeys(ks, rounds) {
		c.round(body, k)
	}

	v := uint16(rounds) ^ mask
	insert(out[:n+1], keyedPos(p1, n+1), byte(v>>8))
	insert(out, keyedPos(p2, n+2), byte(v))
	return out
}

// Open reverses Seal and returns the original bytes and the round count; in is
// not modified. It fails if in is shorter than Overhead or the recovered round
// count is outside [MinRounds, MaxRounds]. A wrong key or corrupted input
// usually fails, but may also yield wrong bytes: the AEAD layers detect that.
func (c *Cipher) Open(idx uint64, in []byte) ([]byte, int, error) {
	if len(in) < Overhead {
		return nil, 0, errShort
	}
	n := len(in) - Overhead
	ks, mask, p1, p2 := c.params(idx)

	body := bytes.Clone(in)
	b1, body := remove(body, keyedPos(p2, n+2))
	b0, body := remove(body, keyedPos(p1, n+1))
	rounds := int((uint16(b0)<<8 | uint16(b1)) ^ mask)
	if rounds < MinRounds || rounds > MaxRounds {
		return nil, 0, errRounds
	}

	rk := roundKeys(ks, rounds)
	for r := len(rk) - 1; r >= 0; r-- {
		c.invRound(body, rk[r])
	}
	c.stream(tagWhiten, idx).XORKeyStream(body, body)
	return body, rounds, nil
}

// roundKey holds one round's keys.
type roundKey struct{ a, b, c uint64 }

// round applies one round to b in place. With w[0..m-1] the little-endian
// words of b and t[0..] its tail bytes (m = len(b)/8):
//
//	forward:  w[i] = sub(w[i] ^ a) * mF + (rotl(w[i-1], 23) ^ b)   i = 0..m-1, w[-1] = c
//	          t[j] = S[t[j] ^ a0] + (T[t[j-1]] ^ b0)               t[-1] = top byte of w[m-1] (or of c)
//	backward: t[j] ^= S[t[j+1]] + c0                               j = last-1..0
//	          w[i] = w[i] * mB ^ (rotl(w[i+1], 41) + c)            i = m-1..0, w[m] = tail word (or b)
//
// sub substitutes every byte through S; a0, b0, c0 are the low bytes of a, b,
// c; the tail word is the tail bytes as a little-endian number. Each chain
// step reads the neighbour's new value, so the forward pass carries a change
// in any byte to every later byte and the backward pass to every earlier one.
// Only a rotation, an XOR and an addition sit on each chain.
func (c *Cipher) round(b []byte, k roundKey) {
	s, t := &c.s, &c.t
	m := len(b) / 8
	words, tail := b[:m*8], b[m*8:]

	prev := k.c
	for i := 0; i < len(words); i += 8 {
		x := sub(s, binary.LittleEndian.Uint64(words[i:])^k.a) * c.mF
		x += bits.RotateLeft64(prev, rotF) ^ k.b
		binary.LittleEndian.PutUint64(words[i:], x)
		prev = x
	}
	pb := byte(prev >> 56)
	a0, b0, c0 := byte(k.a), byte(k.b), byte(k.c)
	for j := range tail {
		pb = s[tail[j]^a0] + (t[pb] ^ b0)
		tail[j] = pb
	}

	for j := len(tail) - 2; j >= 0; j-- {
		tail[j] ^= s[tail[j+1]] + c0
	}
	next := k.b
	if len(tail) > 0 {
		next = tailWord(tail)
	}
	for i := len(words) - 8; i >= 0; i -= 8 {
		x := binary.LittleEndian.Uint64(words[i:])*c.mB ^ (bits.RotateLeft64(next, rotB) + k.c)
		binary.LittleEndian.PutUint64(words[i:], x)
		next = x
	}
}

// invRound undoes round: the passes run in reverse order, each walking the
// opposite way, so the neighbour a step reads still holds the value the
// forward step read.
func (c *Cipher) invRound(b []byte, k roundKey) {
	s, sInv, t := &c.s, &c.sInv, &c.t
	m := len(b) / 8
	words, tail := b[:m*8], b[m*8:]
	a0, b0, c0 := byte(k.a), byte(k.b), byte(k.c)

	last := k.b // what the backward pass chained into the last word
	if len(tail) > 0 {
		last = tailWord(tail)
	}
	for i := 0; i < len(words); i += 8 {
		next := last
		if i+8 < len(words) {
			next = binary.LittleEndian.Uint64(words[i+8:])
		}
		x := binary.LittleEndian.Uint64(words[i:]) ^ (bits.RotateLeft64(next, rotB) + k.c)
		binary.LittleEndian.PutUint64(words[i:], x*c.mBInv)
	}
	for j := 0; j+1 < len(tail); j++ {
		tail[j] ^= s[tail[j+1]] + c0
	}

	for j := len(tail) - 1; j >= 0; j-- {
		var pb byte
		switch {
		case j > 0:
			pb = tail[j-1]
		case m > 0:
			pb = byte(binary.LittleEndian.Uint64(words[len(words)-8:]) >> 56)
		default:
			pb = byte(k.c >> 56)
		}
		tail[j] = sInv[tail[j]-(t[pb]^b0)] ^ a0
	}
	for i := len(words) - 8; i >= 0; i -= 8 {
		prev := k.c
		if i > 0 {
			prev = binary.LittleEndian.Uint64(words[i-8:])
		}
		x := binary.LittleEndian.Uint64(words[i:]) - (bits.RotateLeft64(prev, rotF) ^ k.b)
		binary.LittleEndian.PutUint64(words[i:], sub(sInv, x*c.mFInv)^k.a)
	}
}

// sub substitutes every byte of x through the table s.
func sub(s *[256]byte, x uint64) uint64 {
	return uint64(s[byte(x)]) |
		uint64(s[byte(x>>8)])<<8 |
		uint64(s[byte(x>>16)])<<16 |
		uint64(s[byte(x>>24)])<<24 |
		uint64(s[byte(x>>32)])<<32 |
		uint64(s[byte(x>>40)])<<40 |
		uint64(s[byte(x>>48)])<<48 |
		uint64(s[byte(x>>56)])<<56
}

// tailWord reads up to 8 tail bytes as a little-endian number.
func tailWord(tail []byte) uint64 {
	var w [8]byte
	copy(w[:], tail)
	return binary.LittleEndian.Uint64(w[:])
}

// stream returns the ChaCha20 keystream under c.key with nonce
// tag ‖ 0x000000 ‖ idx (big-endian).
func (c *Cipher) stream(tag byte, idx uint64) *chacha20.Cipher {
	var nonce [chacha20.NonceSize]byte
	nonce[0] = tag
	binary.BigEndian.PutUint64(nonce[4:], idx)
	ks, err := chacha20.NewUnauthenticatedCipher(c.key[:], nonce[:])
	if err != nil {
		panic("custom: chacha20: " + err.Error()) // key and nonce sizes are fixed
	}
	return ks
}

// params reads the per-call values from the start of the params keystream:
// bytes [0:2] round-count mask, [2:6] and [6:10] insertion seeds. ks is left
// at byte 10, where the round keys start.
func (c *Cipher) params(idx uint64) (ks *chacha20.Cipher, mask uint16, p1, p2 uint32) {
	ks = c.stream(tagParams, idx)
	var h [10]byte
	ks.XORKeyStream(h[:], h[:])
	return ks, binary.BigEndian.Uint16(h[0:2]), binary.BigEndian.Uint32(h[2:6]), binary.BigEndian.Uint32(h[6:10])
}

// roundKeys reads 24 bytes (a, b, c, little-endian) per round from ks.
func roundKeys(ks *chacha20.Cipher, rounds int) []roundKey {
	raw := make([]byte, 24*rounds)
	ks.XORKeyStream(raw, raw)
	rk := make([]roundKey, rounds)
	for i := range rk {
		r := raw[24*i:]
		rk[i] = roundKey{binary.LittleEndian.Uint64(r), binary.LittleEndian.Uint64(r[8:]), binary.LittleEndian.Uint64(r[16:])}
	}
	return rk
}

// keyedPos maps an insertion seed to a position in [0, n).
func keyedPos(seed uint32, n int) int {
	return int(uint64(seed) % uint64(n))
}

// insert shifts buf[at:len(buf)-1] one place right and stores v at buf[at].
func insert(buf []byte, at int, v byte) {
	copy(buf[at+1:], buf[at:len(buf)-1])
	buf[at] = v
}

// remove deletes buf[at], shifting the tail left, and returns it and the
// shortened slice.
func remove(buf []byte, at int) (byte, []byte) {
	v := buf[at]
	copy(buf[at:], buf[at+1:])
	return v, buf[:len(buf)-1]
}

// permutation returns a permutation of 0..255 by Fisher–Yates driven by ks,
// using rejection sampling so every index is unbiased.
func permutation(ks *chacha20.Cipher) [256]byte {
	var p [256]byte
	for i := range p {
		p[i] = byte(i)
	}
	for i := 255; i > 0; i-- {
		j := uniform(ks, i+1)
		p[i], p[j] = p[j], p[i]
	}
	return p
}

// uniform returns an unbiased value in [0, m) for 1 <= m <= 256, reading
// keystream bytes one at a time and rejecting those at or above the largest
// multiple of m not exceeding 256.
func uniform(ks *chacha20.Cipher, m int) int {
	limit := 256 - 256%m
	var b [1]byte
	for {
		b[0] = 0
		ks.XORKeyStream(b[:], b[:])
		if v := int(b[0]); v < limit {
			return v % m
		}
	}
}
