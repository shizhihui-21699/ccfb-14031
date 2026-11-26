package tls13

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"echfront/internal/ech"
)

// TestStdlibInterop drives the production-grade crypto/tls client against our
// TLS 1.3 server engine, covering both a plain handshake and an ECH-accepted
// handshake. Success here is the authoritative RFC 8446/RFC 9849 wire-format
// check because the peer is an independent implementation.
func TestStdlibInterop(t *testing.T) {
	cred, err := SelfSignedCredential([]string{"public.example", "secret.therapy.example"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 11, "public.example", 48, ech.DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := ech.NewDecrypter([]*ech.Config{cfg})
	if err != nil {
		t.Fatal(err)
	}
	retryList, err := ech.ConfigList([]*ech.Config{cfg})
	if err != nil {
		t.Fatal(err)
	}

	start := func(withECH bool) net.Listener {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() {
			sc, _ := ln.Accept()
			defer sc.Close()
			rec, rerr := readOneRecord(sc)
			if rerr != nil {
				return
			}
			scfg := ServerConfig{Credential: cred}
			if withECH {
				scfg.ECHDecrypter = dec
				scfg.RetryConfigs = retryList
			}
			_, _ = NewServer(scfg, sc).RunExported(rec)
		}()
		return ln
	}

	dial := func(t *testing.T, ln net.Listener, useECH bool) *tls.ConnectionState {
		t.Helper()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}
		if useECH {
			tlsCfg.ServerName = "secret.therapy.example"
			tlsCfg.EncryptedClientHelloConfigList = retryList
		} else {
			tlsCfg.ServerName = "public.example"
		}
		c := tls.Client(conn, tlsCfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.HandshakeContext(ctx); err != nil {
			t.Fatalf("stdlib handshake (ech=%v): %v", useECH, err)
		}
		cs := c.ConnectionState()
		if cs.Version != tls.VersionTLS13 {
			t.Fatalf("negotiated version 0x%x, want TLS 1.3", cs.Version)
		}
		return &cs
	}

	t.Run("plain", func(t *testing.T) {
		ln := start(false)
		defer ln.Close()
		cs := dial(t, ln, false)
		if cs.ECHAccepted {
			t.Fatal("plain handshake unexpectedly reported ECH accepted")
		}
	})

	t.Run("ech_accepted", func(t *testing.T) {
		ln := start(true)
		defer ln.Close()
		cs := dial(t, ln, true)
		if !cs.ECHAccepted {
			t.Fatal("stdlib client did not accept our ECH")
		}
	})
}

// TestStdlibECHServerBaseline confirms that an ECHConfig we generate is usable
// by the standard library's own ECH server, isolating our config encoding from
// our handshake engine.
func TestStdlibECHServerBaseline(t *testing.T) {
	cred, _ := SelfSignedCredential([]string{"public.example", "secret.therapy.example"})
	cfg, _ := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 11, "public.example", 48, ech.DefaultCipherSuites)
	list, _ := ech.ConfigList([]*ech.Config{cfg})

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		sc, _ := ln.Accept()
		defer sc.Close()
		srv := tls.Server(sc, &tls.Config{
			Certificates: []tls.Certificate{{Certificate: cred.Certificate, PrivateKey: cred.PrivateKey}},
			MinVersion:   tls.VersionTLS13,
			EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
				Config: cfg.Raw, PrivateKey: cfg.PrivateKey, SendAsRetry: false,
			}},
		})
		_ = srv.Handshake()
	}()

	raw, _ := net.Dial("tcp", ln.Addr().String())
	defer raw.Close()
	c := tls.Client(raw, &tls.Config{
		ServerName:                     "secret.therapy.example",
		EncryptedClientHelloConfigList: list,
		MinVersion:                     tls.VersionTLS13,
		InsecureSkipVerify:             true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.ConnectionState().ECHAccepted {
		t.Fatal("stdlib ECH server baseline did not accept ECH")
	}
}
