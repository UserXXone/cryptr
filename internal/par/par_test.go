package par

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
)

func TestDoRunsEveryIndexOnce(t *testing.T) {
	for _, n := range []int{0, 1, 2, 7, 1000} {
		seen := make([]atomic.Int32, n)
		if err := Do(n, func(i int) error { seen[i].Add(1); return nil }); err != nil {
			t.Fatal(err)
		}
		for i := range seen {
			if v := seen[i].Load(); v != 1 {
				t.Fatalf("n=%d: index %d ran %d times", n, i, v)
			}
		}
	}
}

func TestDoReturnsLowestError(t *testing.T) {
	err := Do(100, func(i int) error {
		if i == 37 || i == 80 {
			return fmt.Errorf("job %d", i)
		}
		return nil
	})
	if err == nil || err.Error() != "job 37" {
		t.Fatalf("err = %v, want job 37", err)
	}
	if err := Do(1, func(int) error { return errors.New("x") }); err == nil {
		t.Fatal("single job error lost")
	}
}
