package tls13

import (
	"net"
	"testing"

	"echfront/internal/ech"
)

func newTestCredential(t *testing.T) *Credential {
	t.Helper()
	cred, err := SelfSignedCredential([]string{"public.example", "secret.therapy.example"})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func pipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestPlainHandshake(t *testing.T) {
	cred := newTestCredential(t)
	clientConn, serverConn := pipePair(t)
	serverErr := make(chan error, 1)
	go func() {
		srv := NewServer(ServerConfig{Credential: cred}, serverConn)
		// Feed the first hello via the record reader path inline: read one
		// record, extract its handshake message.
		rec, err := readOneRecord(serverConn)
		if err != nil {
			serverErr <- err
			return
		}
		msg := rec[5:]
		_, err = srv.Run(msg, rec)
		serverErr <- err
	}()

	cli := NewClient(clientConn, nil)
	if err := cli.Handshake(ClientParams{ServerName: "public.example"}); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if cli.ECHAccepted() {
		t.Fatal("plain handshake must not report ECH accepted")
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
}

func TestECHAccepted(t *testing.T) {
	cred := newTestCredential(t)
	cfg, err := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 3, "public.example", 48, ech.DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := ech.NewDecrypter([]*ech.Config{cfg})
	if err != nil {
		t.Fatal(err)
	}

	clientConn, serverConn := pipePair(t)
	serverRes := make(chan *HandshakeResult, 1)
	serverErr := make(chan error, 1)
	go func() {
		srv := NewServer(ServerConfig{
			Credential:    cred,
			ECHDecrypter:  dec,
			RetryConfigs:  mustRetryList(t, cfg),
		}, serverConn)
		rec, err := readOneRecord(serverConn)
		if err != nil {
			serverErr <- err
			return
		}
		res, err := srv.Run(rec[5:], rec)
		if err != nil {
			serverErr <- err
			return
		}
		serverRes <- res
	}()

	cli := NewClient(clientConn, cfg)
	if err := cli.Handshake(ClientParams{ServerName: "secret.therapy.example"}); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if !cli.ECHAccepted() {
		t.Fatal("client did not verify ECH accept confirmation")
	}
	select {
	case err := <-serverErr:
		t.Fatalf("server: %v", err)
	case res := <-serverRes:
		if !res.ECHAccepted {
			t.Fatal("server did not mark ECH accepted")
		}
		if res.InnerSNI != "secret.therapy.example" {
			t.Fatalf("inner SNI = %q", res.InnerSNI)
		}
		if res.OuterSNI != "public.example" {
			t.Fatalf("outer SNI = %q", res.OuterSNI)
		}
	}
}

func TestECHRejected(t *testing.T) {
	cred := newTestCredential(t)
	// Server holds one key; client encrypts to a different, unknown key.
	serverCfg, _ := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 1, "public.example", 0, ech.DefaultCipherSuites)
	clientCfg, _ := ech.NewKeyPair(nil, ech.KEMX25519HKDFSHA256, 2, "public.example", 0, ech.DefaultCipherSuites)
	dec, _ := ech.NewDecrypter([]*ech.Config{serverCfg})

	retryList, err := ech.ConfigList([]*ech.Config{serverCfg})
	if err != nil {
		t.Fatal(err)
	}

	clientConn, serverConn := pipePair(t)
	go func() {
		srv := NewServer(ServerConfig{
			Credential:    cred,
			ECHDecrypter:  dec,
			RetryConfigs:  retryList,
		}, serverConn)
		rec, err := readOneRecord(serverConn)
		if err != nil {
			t.Logf("server read: %v", err)
			return
		}
		if _, err := srv.Run(rec[5:], rec); err != nil {
			t.Logf("server run: %v", err)
		}
	}()

	cli := NewClient(clientConn, clientCfg)
	if err := cli.Handshake(ClientParams{ServerName: "secret.therapy.example"}); err != nil {
		t.Fatalf("reject handshake must still complete: %v", err)
	}
	if cli.ECHAccepted() {
		t.Fatal("server should not have accepted ECH with an unknown key")
	}
	if len(cli.RetryConfigs()) == 0 {
		t.Fatal("client expected retry_configs in EncryptedExtensions")
	}
	// The retry list must parse back to the server's config.
	parsed, err := ech.ParseConfigList(cli.RetryConfigs())
	if err != nil || len(parsed) != 1 || parsed[0].PublicName != "public.example" {
		t.Fatalf("retry config list invalid: %v", err)
	}
}

func mustRetryList(t *testing.T, cfg *ech.Config) []byte {
	t.Helper()
	list, err := ech.ConfigList([]*ech.Config{cfg})
	if err != nil {
		t.Fatal(err)
	}
	return list
}
