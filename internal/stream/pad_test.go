package stream

import (
	"testing"

	"github.com/UserXXone/cryptr/internal/textenc"
)

func TestPadme(t *testing.T) {
	for in, want := range map[int64]int64{0: 0, 1: 1, 9: 10, 1000: 1024, 1025: 1088} {
		if got := Padme(in); got != want {
			t.Errorf("Padme(%d)=%d want %d", in, got, want)
		}
	}
	l := int64(1_000_000_000)
	if p := Padme(l); p < l || float64(p-l)/float64(l) > 0.12 {
		t.Errorf("Padme(1e9)=%d overhead too high", p)
	}
}

func TestPlanMinChars(t *testing.T) {
	p := Plan(0, 5, 2048, false)
	n := textenc.EncodedLen(OutputLen(p))
	if n < 2048 || n >= 2048+70 {
		t.Fatalf("encoded len %d for min 2048", n)
	}
}

func TestPlanLargeMin(t *testing.T) {
	for _, m := range []int64{100000, 1_000_000_000} {
		p := Plan(10, 3, m, false)
		n := textenc.EncodedLen(OutputLen(p))
		if n < m || n >= m+200 {
			t.Fatalf("min %d: encoded len %d", m, n)
		}
	}
}

func TestPlanSameBucket(t *testing.T) {
	if a, b := Plan(1, 4, 2048, false), Plan(300, 4, 2048, false); a != b {
		t.Fatalf("%d != %d", a, b)
	}
}

func TestPlanParanoid(t *testing.T) {
	base := Plan(5000, 4, 2048, false)
	for i := 0; i < 200; i++ {
		p := Plan(5000, 4, 2048, true)
		if p < base || p > base+base/4 {
			t.Fatalf("paranoid %d outside [%d,%d]", p, base, base+base/4)
		}
	}
}
