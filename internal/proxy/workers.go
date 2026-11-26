package proxy

import "runtime"

// defaultWorkers sizes the HPKE concurrency semaphore. HPKE open is short and
// CPU-bound; twice GOMAXPROCS keeps the available cores busy even while a few
// goroutines block on allocation without letting a handshake flood create an
// unbounded number of goroutines.
func defaultWorkers() int {
	n := runtime.GOMAXPROCS(0) * 2
	if n < 4 {
		n = 4
	}
	return n
}
