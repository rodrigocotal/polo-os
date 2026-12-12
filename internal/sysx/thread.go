package sysx

import (
	"runtime"
	"syscall"
)

// OnOwnThread runs fn on an OS thread that is used for nothing else and
// ends when fn has returned. It is for code that changes something about
// the thread it runs on, such as the namespaces the thread is in: the
// change ends with the thread, and no other goroutine can ever find itself
// running with it.
//
// fn never runs on the main thread of the process. That thread cannot be
// ended: the Go runtime parks it instead, for good, so a change made to it
// would stay for as long as the process lives. It is also the thread that
// /proc/self describes, so the change would show in everything the process
// reads about itself there.
func OnOwnThread(fn func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if syscall.Gettid() == syscall.Getpid() {
			// The main thread. Keep it, locked to this goroutine, for as
			// long as the work takes: the goroutine started for the work
			// then cannot be given it. Afterwards it goes back unchanged.
			defer runtime.UnlockOSThread()
			OnOwnThread(fn)
			return
		}
		// Deliberately not unlocked: the Go runtime ends a thread whose
		// goroutine returns while still locked to it.
		fn()
	}()
	<-done
}
