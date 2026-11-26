// Package proxy implements the split-mode ECH frontend.
//
// The frontend terminates TCP but not TLS for origin sites. For every
// connection it peeks at the first ClientHello, classifies it into one of
// three paths, and splices the raw byte stream to the chosen backend:
//
//	plain    – no ECH extension (legacy browsers): forward untouched
//	accepted – ECH decrypted: forward the reconstructed ClientHelloInner,
//	           routed by the encrypted inner SNI
//	rejected – ECH attempted but undecryptable: forward the outer ClientHello
//	           to the public-name/reject backend, which completes the outer
//	           TLS 1.3 handshake and emits retry configs
//
// Because HPKE opens are bounded CPU work and the steady state is a kernel
// splice, the proxy adds essentially no per-byte cost and cannot become a
// decryption bottleneck behind a modest worker pool.
package proxy

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"echfront/internal/ech"
	"echfront/internal/record"
)

// Config configures the frontend.
type Config struct {
	// Listen is the client-facing TCP address.
	Listen string
	// Router maps SNI names to backend dial addresses.
	Router *Router
	// Decrypter holds the ECH private keys. Required for ECH; when nil the
	// proxy behaves as a pure TLS passthrough (useful for staged rollout).
	Decrypter *ech.Decrypter
	// RejectBackend is the public-name origin that answers rejected ECH
	// attempts with retry configs. If empty, the router default is used.
	RejectBackend string
	// DialTimeout bounds backend dial time.
	DialTimeout time.Duration
	// ReadTimeout bounds the time to read the first ClientHello, defusing
	// slowloris holds on frontend memory/goroutines.
	ReadTimeout time.Duration
	// IdleTimeout, when positive, caps the lifetime of a spliced connection
	// with no data. It reclaims stalled proxied sessions. Zero means no cap
	// beyond the operating system's own TCP keepalive behavior.
	IdleTimeout time.Duration
	// DecryptWorkers caps concurrent HPKE trial-decryption work. Zero means
	// GOMAXPROCS*2.
	DecryptWorkers int
	// Dialer is overridable in tests.
	Dialer dialer
}

// Stats are the operational counters. They use atomic int64 so tests and
// metrics can read them directly; the cmd layer can also publish a snapshot
// through expvar if an HTTP debug surface is enabled.
type Stats struct {
	Total       atomic.Int64
	Plain       atomic.Int64
	Accepted    atomic.Int64
	Rejected    atomic.Int64
	NoRoute     atomic.Int64
	NonTLS      atomic.Int64
	DialFailed  atomic.Int64
	ReadTimeout atomic.Int64
	BytesUp     atomic.Int64
	BytesDown   atomic.Int64
}

// Frontend is the running ECH proxy.
type Frontend struct {
	cfg   Config
	stats Stats

	// Semaphore bounding HPKE concurrency. A buffered channel acts as a
	// fair (FIFO-ish) worker pool without spawning idle goroutines.
	decryptSlots chan struct{}

	ln net.Listener
	wg sync.WaitGroup
}

// New validates the config and constructs a Frontend.
func New(cfg Config) (*Frontend, error) {
	if cfg.Router == nil {
		return nil, errors.New("proxy: Router is required")
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 10 * time.Second
	}
	if cfg.DecryptWorkers <= 0 {
		cfg.DecryptWorkers = defaultWorkers()
	}
	if cfg.Dialer == nil {
		cfg.Dialer = netDialer{d: &net.Dialer{Timeout: cfg.DialTimeout}}
	}
	f := &Frontend{
		cfg:          cfg,
		decryptSlots: make(chan struct{}, cfg.DecryptWorkers),
	}
	return f, nil
}

// Stats returns the live counters.
func (f *Frontend) Stats() *Stats { return &f.stats }

// Serve accepts connections until the listener closes.
func (f *Frontend) Serve(ln net.Listener) error {
	f.ln = ln
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		f.wg.Add(1)
		go func(c net.Conn) {
			defer f.wg.Done()
			f.handle(c)
		}(conn)
	}
}

// Close waits for in-flight connections to drain.
func (f *Frontend) Close() {
	f.wg.Wait()
}

func (f *Frontend) handle(client net.Conn) {
	f.stats.Total.Add(1)
	defer client.Close()

	if f.cfg.ReadTimeout > 0 {
		_ = client.SetReadDeadline(time.Now().Add(f.cfg.ReadTimeout))
	}

	rr := record.NewReader(client)
	msg, consumed, err := rr.FirstHandshakeMessage()
	if err != nil {
		if errors.Is(err, record.ErrNotTLS) {
			f.stats.NonTLS.Add(1)
		} else if isTimeout(err) {
			f.stats.ReadTimeout.Add(1)
		}
		return
	}
	// Clear the deadline; the backend connection is splice-managed after this.
	_ = client.SetReadDeadline(time.Time{})

	// No ECH support configured, or staged rollout: pure passthrough. This is
	// exactly the legacy-browser path, so it is counted as plain.
	if f.cfg.Decrypter == nil {
		f.stats.Plain.Add(1)
		f.forward(client, consumed, f.routeFor(msg, "", true))
		return
	}

	// Bound the HPKE work. Acquiring here (rather than spawning a goroutine per
	// connection first) applies backpressure to accept under ECH-heavy floods.
	f.decryptSlots <- struct{}{}
	res, err := f.cfg.Decrypter.Handle(msg)
	<-f.decryptSlots
	if err != nil {
		// Unparseable ClientHello: nothing safe to route.
		f.stats.NonTLS.Add(1)
		return
	}

	switch res.Outcome {
	case ech.OutcomePlain:
		// Legacy client: identical behavior to a proxy without ECH.
		f.stats.Plain.Add(1)
		f.forward(client, consumed, f.routeFor(msg, res.OuterSNI, true))

	case ech.OutcomeAccepted:
		f.stats.Accepted.Add(1)
		// The backend receives the inner handshake message. We re-wrap it in
		// one TLS record: a TLS 1.3 ClientHello always fits in a single record
		// because the record reader enforces the handshake size bound. The
		// client's remaining bytes (the rest of its record stream, already
		// encrypted under the inner handshake) are then spliced unchanged.
		innerRecord := wrapSingleRecord(res.Inner)
		f.forwardInner(client, innerRecord, f.routeFor(msg, res.InnerSNI, false))

	default: // OutcomeRejected
		f.stats.Rejected.Add(1)
		addr := f.rejectAddr()
		if addr == "" {
			addr = f.routeFor(msg, res.OuterSNI, true)
		}
		// Forward the *outer* stream unchanged; the reject backend terminates
		// the outer handshake and sends retry configs.
		f.forward(client, consumed, addr)
	}
}

// splice runs the bidirectional copy and applies the idle timeout when set.
func (f *Frontend) splice(c, b net.Conn) (int64, int64) {
	if f.cfg.IdleTimeout > 0 {
		deadline := time.Now().Add(f.cfg.IdleTimeout)
		_ = c.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
	}
	return splice(c, b)
}

// forward splices the original (outer/plain) record stream to addr. The
// already-read prefix is written first, then the live socket is spliced.
func (f *Frontend) forward(client net.Conn, consumed []byte, addr string) {
	if addr == "" {
		f.stats.NoRoute.Add(1)
		return
	}
	backend, err := f.dial(addr)
	if err != nil {
		f.stats.DialFailed.Add(1)
		return
	}
	defer backend.Close()

	if _, err := backend.Write(consumed); err != nil {
		return
	}
	up, down := f.splice(client, backend)
	f.stats.BytesUp.Add(up)
	f.stats.BytesDown.Add(down)
}

// forwardInner splices to a backend after feeding it the inner ClientHello
// record. The client-side connection itself is spliced untouched afterwards.
func (f *Frontend) forwardInner(client net.Conn, innerRecord []byte, addr string) {
	if addr == "" {
		f.stats.NoRoute.Add(1)
		return
	}
	backend, err := f.dial(addr)
	if err != nil {
		f.stats.DialFailed.Add(1)
		return
	}
	defer backend.Close()

	if _, err := backend.Write(innerRecord); err != nil {
		return
	}
	up, down := f.splice(client, backend)
	f.stats.BytesUp.Add(up)
	f.stats.BytesDown.Add(down)
}

func (f *Frontend) dial(addr string) (net.Conn, error) {
	return f.cfg.Dialer.Dial("tcp", addr)
}

func (f *Frontend) routeFor(_ []byte, sni string, allowDefault bool) string {
	addr, err := f.cfg.Router.Route(sni)
	if err != nil {
		if allowDefault {
			return f.cfg.Router.defaultAddr()
		}
		return ""
	}
	return addr
}

func (f *Frontend) rejectAddr() string { return f.cfg.RejectBackend }

func (r *Router) defaultAddr() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.default_
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// wrapSingleRecord wraps a handshake message in one TLS handshake record.
// TLS 1.3 allows up to 2^14 plaintext bytes per record; the record reader
// rejects larger ClientHellos, so a single record always suffices.
func wrapSingleRecord(handshakeMsg []byte) []byte {
	out := make([]byte, record.RecordHeaderLen+len(handshakeMsg))
	out[0] = record.ContentTypeHandshake
	out[1], out[2] = 0x03, 0x01 // legacy version, universally tolerated
	out[3] = byte(len(handshakeMsg) >> 8)
	out[4] = byte(len(handshakeMsg))
	copy(out[5:], handshakeMsg)
	return out
}
