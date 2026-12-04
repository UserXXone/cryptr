// Package par runs independent jobs on all CPUs.
package par

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// Workers is the number of jobs Do runs at once: one per CPU Go may use.
func Workers() int { return max(1, runtime.GOMAXPROCS(0)) }

// Do calls f(i) for every i in [0, n), spread over up to Workers()
// goroutines, and waits for all of them. It returns the error of the lowest i
// whose call failed, or nil. With n <= 1 or a single CPU it runs f in the
// calling goroutine.
func Do(n int, f func(i int) error) error {
	w := min(n, Workers())
	if w <= 1 {
		for i := range n {
			if err := f(i); err != nil {
				return err
			}
		}
		return nil
	}
	errs := make([]error, n)
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(w)
	for range w {
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= n {
					return
				}
				errs[i] = f(i)
			}
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
