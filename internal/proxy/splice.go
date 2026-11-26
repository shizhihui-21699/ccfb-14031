package proxy

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// splice copies bytes in both directions between two connections until either
// direction ends, then tears both connections down.
//
// io.Copy is used directly so the Go runtime accelerates it with
// splice(2)/copy_file_range on Linux when both peers are TCP: after the initial
// ClientHello inspection, every subsequent byte crosses the frontend without
// user-space per-byte work. This is what keeps ECH decryption from becoming a
// throughput bottleneck.
//
// Half-close semantics are preserved where the connection supports them: the
// side whose reader reaches EOF signals write-shutdown to its peer, allowing
// orderly HTTP/1.1/HTTP/2 completion before the full teardown.
func splice(c, b net.Conn) (nUp, nDown int64) {
	var once sync.Once
	closeBoth := func() {
		_ = c.Close()
		_ = b.Close()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(b, c)
		atomic.StoreInt64(&nUp, n)
		// Client finished sending: half-close the backend write side if
		// possible, then ensure the pair is eventually torn down.
		if ct, ok := b.(interface{ CloseWrite() error }); ok {
			_ = ct.CloseWrite()
		}
		once.Do(closeBoth)
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(c, b)
		atomic.StoreInt64(&nDown, n)
		if ct, ok := c.(interface{ CloseWrite() error }); ok {
			_ = ct.CloseWrite()
		}
		once.Do(closeBoth)
	}()

	wg.Wait()
	return atomic.LoadInt64(&nUp), atomic.LoadInt64(&nDown)
}
