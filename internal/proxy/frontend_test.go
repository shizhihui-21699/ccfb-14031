package proxy

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"echfront/internal/ech"
)

// memoryDialer routes dial calls to real loopback listeners keyed by address.
type memoryDialer struct {
	mu       sync.Mutex
	backends map[string]net.Listener
	got      []string
}

func (m *memoryDialer) Dial(network, address string) (net.Conn, error) {
	m.mu.Lock()
	ln, ok := m.backends[address]
	m.got = append(m.got, address)
	m.mu.Unlock()
	if !ok {
		return nil, net.ErrClosed
	}
	return net.Dial("tcp", ln.Addr().String())
}

func (m *memoryDialer) register(addr string, ln net.Listener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.backends[addr] = ln
}

// startBackend accepts one connection and returns the first record bytes it
// receives plus an echo of anything else, so tests can assert routing.
func startBackend(t *testing.T, label string) (addr string, firstRecord *[]byte, ln net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	record := new([]byte)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		*record = append([]byte(nil), buf[:n]...)
		// Echo a marker so splice liveness is observable, then close. The
		// close gives the proxy's downstream io.Copy an EOF so splice returns.
		_, _ = conn.Write([]byte("backend-" + label))
	}()
	return ln.Addr().String(), record, ln
}

// startMultiBackend accepts connections in a loop, echoing a marker on each.
// It is used when a test opens more than one connection to the same backend.
func startMultiBackend(t *testing.T, label string) (addr string, ln net.Listener) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 4096)
				_, _ = c.Read(buf)
				_, _ = c.Write([]byte("backend-" + label))
			}(conn)
		}
	}()
	return ln.Addr().String(), ln
}

func newTestFrontend(t *testing.T, d *memoryDialer, router *Router, dec *ech.Decrypter) *Frontend {
	t.Helper()
	f, err := New(Config{
		Router:         router,
		Decrypter:      dec,
		Dialer:         d,
		DialTimeout:    2 * time.Second,
		ReadTimeout:    2 * time.Second,
		IdleTimeout:    2 * time.Second,
		DecryptWorkers: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPlainPassthrough(t *testing.T) {
	router := NewRouter()
	addr, got, ln := startBackend(t, "plain")
	defer ln.Close()
	router.Replace(map[string]string{"legacy.example": addr}, addr)

	d := &memoryDialer{backends: map[string]net.Listener{}}
	d.register(addr, ln)
	fe := newTestFrontend(t, d, router, nil)

	client, srv := net.Pipe()
	defer client.Close()
	go fe.handle(srv)

	// A plain ClientHello (no ECH) followed by a payload byte.
	ch := plainClientHelloRecord("legacy.example")
	if _, err := client.Write(ch); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte{0xAA}); err != nil {
		t.Fatal(err)
	}

	resp := make([]byte, 32)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatalf("read backend echo: %v", err)
	}
	if string(resp[:n]) != "backend-plain" {
		t.Fatalf("unexpected response %q", resp[:n])
	}
	if got == nil || len(*got) == 0 {
		t.Fatal("backend never received the ClientHello record")
	}
	if (*got)[0] != 22 {
		t.Fatalf("backend first byte = %d, want handshake record 22", (*got)[0])
	}
}

func TestECHAcceptedRoutesByInnerSNI(t *testing.T) {
	cfg, err := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 5, "public.example", 48, ech.DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := ech.NewDecrypter([]*ech.Config{cfg})

	secretAddr, _, secretLn := startBackend(t, "secret")
	defer secretLn.Close()
	publicAddr, _, publicLn := startBackend(t, "public")
	defer publicLn.Close()

	router := NewRouter()
	router.Replace(map[string]string{
		"secret.therapy.example": secretAddr,
		"public.example":         publicAddr,
	}, publicAddr)

	d := &memoryDialer{backends: map[string]net.Listener{}}
	d.register(secretAddr, secretLn)
	d.register(publicAddr, publicLn)
	fe := newTestFrontend(t, d, router, dec)

	// Build an ECH outer ClientHello whose inner SNI is the secret site.
	innerMsg, outerRecord := buildECHOuterRecord(t, cfg, "secret.therapy.example", "public.example")
	_ = innerMsg

	client, srv := net.Pipe()
	defer client.Close()
	go fe.handle(srv)

	if _, err := client.Write(outerRecord); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 32)
	n, _ := client.Read(resp)
	if string(resp[:n]) != "backend-secret" {
		t.Fatalf("ECH accepted must route to secret backend, got %q", resp[:n])
	}
	if last := d.got[len(d.got)-1]; last != secretAddr {
		t.Fatalf("routed to %q, want %q", last, secretAddr)
	}
}

func TestECHRejectedFallsBackToPublicBackend(t *testing.T) {
	serverCfg, _ := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 1, "public.example", 0, ech.DefaultCipherSuites)
	clientCfg, _ := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 2, "public.example", 0, ech.DefaultCipherSuites)
	dec, _ := ech.NewDecrypter([]*ech.Config{serverCfg})

	publicAddr, got, publicLn := startBackend(t, "public")
	defer publicLn.Close()
	router := NewRouter()
	router.Replace(map[string]string{"public.example": publicAddr}, publicAddr)

	d := &memoryDialer{backends: map[string]net.Listener{}}
	d.register(publicAddr, publicLn)
	fe := newTestFrontend(t, d, router, dec)

	_, outerRecord := buildECHOuterRecord(t, clientCfg, "secret.example", "public.example")
	client, srv := net.Pipe()
	defer client.Close()
	go fe.handle(srv)

	if _, err := client.Write(outerRecord); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 32)
	n, _ := client.Read(resp)
	if string(resp[:n]) != "backend-public" {
		t.Fatalf("reject must fall back to public backend, got %q", resp[:n])
	}
	// The public backend must receive the UNMODIFIED outer ClientHello.
	if got == nil || !bytes.Contains(*got, []byte("public.example")) {
		t.Fatal("reject backend did not receive the outer ClientHello intact")
	}
}

func TestStatsCounters(t *testing.T) {
	router := NewRouter()
	addr, ln := startMultiBackend(t, "s")
	defer ln.Close()
	router.Replace(map[string]string{"a.example": addr}, addr)
	d := &memoryDialer{backends: map[string]net.Listener{}}
	d.register(addr, ln)
	fe := newTestFrontend(t, d, router, nil)

	// Real TCP on both sides mirrors production splice semantics.
	feLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer feLn.Close()
	go func() { _ = fe.Serve(feLn) }()

	for i := 0; i < 3; i++ {
		conn, err := net.Dial("tcp", feLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(plainClientHelloRecord("a.example")); err != nil {
			t.Fatal(err)
		}
		// Best-effort read of the backend echo; its outcome is irrelevant to
		// the counter assertions, and the idle timeout reaps the connection.
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
		_ = conn.Close()
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && fe.Stats().Plain.Load() != 3 {
		time.Sleep(5 * time.Millisecond)
	}
	if fe.Stats().Total.Load() != 3 {
		t.Fatalf("total = %d, want 3", fe.Stats().Total.Load())
	}
	if fe.Stats().Plain.Load() != 3 {
		t.Fatalf("plain = %d, want 3", fe.Stats().Plain.Load())
	}
}
