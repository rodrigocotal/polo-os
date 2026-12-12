package sysx

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The main thread of a process cannot be ended, and it is the thread that
// /proc/self describes. Code that changes its thread must never be given
// that one, however the scheduler happens to hand out threads.
func TestOnOwnThreadNeverUsesTheMainThread(t *testing.T) {
	main := syscall.Getpid()
	var onMain, calls atomic.Int64
	var mu sync.Mutex
	used := map[int]bool{}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 400; i++ {
				ran := false
				OnOwnThread(func() {
					ran = true
					tid := syscall.Gettid()
					if tid == main {
						onMain.Add(1)
					}
					mu.Lock()
					used[tid] = true
					mu.Unlock()
				})
				if !ran {
					t.Error("the function was not run before OnOwnThread returned")
				}
				calls.Add(1)
				// Let the main thread go idle now and then, so that the
				// scheduler has every chance to hand it out.
				if i%50 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	if n := onMain.Load(); n != 0 {
		t.Errorf("%d of %d calls ran on the main thread", n, calls.Load())
	}
	// Every thread that was used is gone again: none went back to the
	// scheduler. (The last ones may take a moment to end.)
	left := 0
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		left = 0
		for tid := range used {
			if _, err := os.Stat(fmt.Sprintf("/proc/self/task/%d", tid)); err == nil {
				left++
			}
		}
		if left == 0 || time.Now().After(deadline) {
			break
		}
	}
	if left != 0 {
		t.Errorf("%d of the %d threads that were used are still there", left, len(used))
	}
	if len(used) < 100 {
		t.Errorf("control: only %d different threads were used in %d calls", len(used), calls.Load())
	}
}
