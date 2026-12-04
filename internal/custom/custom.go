// Package custom is Cryptr's own keyed byte transformation: the outermost of
// the three encryption layers, keyed independently of the AES-256-GCM and
// XChaCha20-Poly1305 layers beneath it.
//
// Seal whitens the input with a keyed ChaCha20 keystream, applies a chosen
// number of rounds (keyed substitution followed by a forward and a backward
// chained mixing pass), and hides the round count as two masked bytes inserted
// at keyed positions. The output is two bytes longer than the input.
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
	tagTables byte = 0x00 // all-zero nonce: S and T, once per key
	tagWhiten byte = 0xFE // per call: whitening of the whole input
	tagParams byte = 0xFF // per call: mask, insertion seeds, round keys
)

// Cipher is the custom layer under one key. It only reads its fields after
// New, so it is safe for concurrent use.
type Cipher struct {
	key  [32]byte
	s    [256]byte // keyed substitution
	sInv [256]byte // inverse of s
	t    [256]byte // second keyed permutation, used by the forward pass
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
	return c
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
	rk := roundKeys(ks, rounds)
	for r := 0; r < len(rk); r += 3 {
		c.round(body, rk[r], rk[r+1], rk[r+2])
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
	for r := len(rk) - 3; r >= 0; r -= 3 {
		c.invRound(body, rk[r], rk[r+1], rk[r+2])
	}
	c.stream(tagWhiten, idx).XORKeyStream(body, body)
	return body, rounds, nil
}

// round applies one round to b in place, with round keys ka, kb, kc:
//
//	substitute: b[i] = S[b[i] ^ ka]           for every i
//	forward:    b[i] += T[b[i-1]] ^ kb         for i = 1..n-1 (b[i-1] already updated)
//	backward:   b[i] ^= S[b[i+1]] + kc         for i = n-2..0 (b[i+1] already updated)
//
// The forward pass carries a change in any byte to every later byte, the
// backward pass to every earlier one.
//
// Both mixing passes are serial chains through a table lookup, which is what
// bounds the speed. To keep the chains short, the substitution is done inside
// the forward pass (its lookup is off the chain), kb and kc are folded into
// per-round copies of T and S, and the chained value is kept in a local.
func (c *Cipher) round(b []byte, ka, kb, kc byte) {
	if len(b) == 0 {
		return
	}
	s := &c.s
	var tkb, skc [256]byte // T[x] ^ kb and S[x] + kc
	for x := range 256 {
		tkb[x] = c.t[x] ^ kb
		skc[x] = s[x] + kc
	}
	prev := s[b[0]^ka]
	b[0] = prev
	for i := 1; i < len(b); i++ {
		prev = s[b[i]^ka] + tkb[prev] // substitute b[i], then the forward step
		b[i] = prev
	}
	next := b[len(b)-1]
	for i := len(b) - 2; i >= 0; i-- {
		next = b[i] ^ skc[next]
		b[i] = next
	}
}

// invRound undoes round: the steps run in reverse order, and each mixing pass
// walks the opposite way so the neighbour it reads still holds the value the
// forward step read.
func (c *Cipher) invRound(b []byte, ka, kb, kc byte) {
	s, sInv, t := &c.s, &c.sInv, &c.t
	if len(b) >= 2 {
		head, tail := b[:len(b)-1], b[1:] // tail[i] is b[i+1]
		for i := range head {
			head[i] ^= s[tail[i]] + kc
		}
		for i := len(b) - 1; i > 0; i-- {
			b[i] -= t[b[i-1]] ^ kb
		}
	}
	for i, v := range b {
		b[i] = sInv[v] ^ ka
	}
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

// roundKeys reads 3 bytes (ka, kb, kc) per round from ks.
func roundKeys(ks *chacha20.Cipher, rounds int) []byte {
	rk := make([]byte, 3*rounds)
	ks.XORKeyStream(rk, rk)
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
