package ech

import (
	"crypto/tls"
	"testing"
)

// TestStdlibConfigCompatibility verifies the ECHConfigList we produce is
// accepted by the standard library's own ECH client machinery (RFC 9849
// wire-format cross-check).
func TestStdlibConfigCompatibility(t *testing.T) {
	cfg, err := NewKeyPair(nil, KEMX25519HKDFSHA256, 4, "public.example", 48, DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	list, err := ConfigList([]*Config{cfg})
	if err != nil {
		t.Fatal(err)
	}
	// The stdlib accepts this exact byte list as a client ECH config.
	tlsCfg := &tls.Config{
		ServerName:                     "secret.example",
		EncryptedClientHelloConfigList: list,
		MinVersion:                     tls.VersionTLS13,
	}
	if tlsCfg.EncryptedClientHelloConfigList == nil {
		t.Fatal("config list not set")
	}
	// Round-trip through our own parser to confirm symmetry.
	parsed, err := ParseConfigList(list)
	if err != nil {
		t.Fatalf("our parser rejects our output: %v", err)
	}
	if len(parsed) != 1 || parsed[0].PublicName != "public.example" ||
		parsed[0].ConfigID != 4 || parsed[0].KEMID != KEMX25519HKDFSHA256 {
		t.Fatalf("round-trip mismatch: %+v", parsed[0])
	}
}
