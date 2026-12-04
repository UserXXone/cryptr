package stream

import (
	"crypto/rand"
	"math/big"
	"math/bits"

	"github.com/UserXXone/cryptr/internal/cascade"
	"github.com/UserXXone/cryptr/internal/textenc"
)

// ChunkSize is the number of plaintext bytes per chunk.
const ChunkSize = 65536

// fixedHeader is the inner header length without the name.
const fixedHeader = 23

// Padme rounds l up so that at most O(log log l) low bits are significant,
// bounding the length leak while keeping overhead at or below ~12%.
func Padme(l int64) int64 {
	if l < 2 {
		return l
	}
	e := int64(bits.Len64(uint64(l)) - 1)
	s := int64(bits.Len64(uint64(e)))
	lastBits := e - s
	mask := int64(1)<<lastBits - 1
	return (l + mask) &^ mask
}

// OutputLen is the binary size of a sealed file with inner plaintext length p.
func OutputLen(p int64) int64 {
	n := p
	if n < 1 {
		n = 1
	}
	chunks := (n + ChunkSize - 1) / ChunkSize
	return 32 + p + cascade.ChunkOverhead*chunks
}

// Plan returns the inner plaintext length P to pad to.
func Plan(contentLen int64, nameLen int, minChars int64, paranoid bool) int64 {
	p := Padme(fixedHeader + int64(nameLen) + contentLen)
	if minChars > 0 && textenc.EncodedLen(OutputLen(p)) < minChars {
		// EncodedLen(OutputLen(x)) is monotonic and >= x, so minChars is a
		// valid upper bound for the search.
		lo, hi := p, minChars
		for lo < hi {
			mid := lo + (hi-lo)/2
			if textenc.EncodedLen(OutputLen(mid)) >= minChars {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		p = lo
	}
	if paranoid {
		n, err := rand.Int(rand.Reader, big.NewInt(p/4+1))
		if err != nil {
			panic("stream: crypto/rand: " + err.Error())
		}
		p += n.Int64()
	}
	return p
}
