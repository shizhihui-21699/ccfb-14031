package ech

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// fakeListener yields a pre-created net.Pipe endpoint as its Accept result.
type pipeListener struct{ ch chan net.Conn }

func (l *pipeListener) Accept() (net.Conn, error) { c, ok := <-l.ch; if !ok { return nil, net.ErrClosed }; return c, nil }
func (l *pipeListener) Close() error              { close(l.ch); return nil }
func (l *pipeListener) Addr() net.Addr            { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "tcp" }
func (pipeAddr) String() string  { return "pipe" }

// TestStdlibECHClientWeCanDecrypt drives a real crypto/tls client configured
// with our ECHConfigList, captures its ClientHello, and asserts our decrypter
// accepts it and recovers the inner SNI. This is the definitive RFC 9849
// wire-interop check because the client bytes come from a independent,
// production-grade ECH implementation.
func TestStdlibECHClientWeCanDecrypt(t *testing.T) {
	cfg, err := NewKeyPair(nil, KEMX25519HKDFSHA256, 9, "public.example", 48, DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := ConfigList([]*Config{cfg})
	dec, _ := NewDecrypter([]*Config{cfg})

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	ln := &pipeListener{ch: make(chan net.Conn, 1)}
	ln.ch <- serverConn

	clientErr := make(chan error, 1)
	go func() {
		tlsCfg := &tls.Config{
			ServerName:                     "secret.therapy.example",
			EncryptedClientHelloConfigList: list,
			MinVersion:                     tls.VersionTLS13,
			InsecureSkipVerify:             true,
		}
		c := tls.Client(clientConn, tlsCfg)
		// We only need the ClientHello bytes; a full handshake isn't possible
		// without a matching server, so drive it in the background and read
		// the hello on the other side concurrently.
		_ = c.HandshakeContext(context.Background())
		clientErr <- nil
	}()

	// Read the raw ClientHello record from the client pipe.
	rec := make([]byte, 65535)
	serverConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := serverConn.Read(rec)
	if err != nil {
		t.Fatalf("read client hello: %v", err)
	}
	record := rec[:n]
	if record[0] != 22 {
		t.Fatalf("first record type = %d, want handshake(22)", record[0])
	}
	// Strip the 5-byte record header to get the handshake message.
	msg := record[5:]
	// A single record may not hold the whole hello; loop until complete.
	bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	for len(msg) < 4+bodyLen {
		more := make([]byte, 65535)
		m, rerr := serverConn.Read(more)
		if rerr != nil {
			t.Fatalf("read continuation: %v", rerr)
		}
		// Skip continuation record headers.
		msg = append(msg, more[5:m]...)
	}

	res, err := dec.Handle(msg)
	if err != nil {
		t.Fatalf("our decrypter rejected stdlib client: %v", err)
	}
	if res.Outcome != OutcomeAccepted {
		t.Fatalf("want accepted, got %v reason=%v", res.Outcome, res.RejectReason)
	}
	if res.InnerSNI != "secret.therapy.example" {
		t.Fatalf("inner SNI = %q, want secret.therapy.example", res.InnerSNI)
	}
	if res.OuterSNI != "public.example" {
		t.Fatalf("outer SNI = %q, want public.example", res.OuterSNI)
	}
	t.Logf("successfully decrypted stdlib ECH ClientHello: outer=%q inner=%q",
		res.OuterSNI, res.InnerSNI)
}
