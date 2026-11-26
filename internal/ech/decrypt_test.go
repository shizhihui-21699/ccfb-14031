package ech

import (
	"crypto/hpke"
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

// buildInnerClientHello constructs a plausible ClientHelloInner for tests.
// It includes the mandatory inner ECH extension (single byte 0x01), SNI,
// supported_versions(TLS 1.3), and a reference to two outer extensions via
// ech_outer_extensions so reconstruction is exercised end to end.
func buildInnerClientHello(t *testing.T, innerSNI string, random []byte, outerExtTypes []uint16) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(TypeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303) // legacy_version
		b.AddBytes(random)  // 32-byte random
		b.AddUint8(0)       // legacy_session_id <0..32> empty

		// cipher_suites: TLS_AES_128_GCM_SHA256 + TLS_CHACHA20_POLY1305_SHA256
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x1301)
			b.AddUint16(0x1303)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) }) // null compression

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			// server_name
			b.AddUint16(ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0) // host_name
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(innerSNI))
					})
				})
			})

			// supported_versions with TLS 1.3
			b.AddUint16(ExtensionSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(0x0304)
				})
			})

			// ech_outer_extensions referencing outer-only extensions, in order
			if len(outerExtTypes) > 0 {
				b.AddUint16(ExtensionECHOuterExtensions)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, ty := range outerExtTypes {
							b.AddUint16(ty)
						}
					})
				})
			}

			// inner encrypted_client_hello: body == 0x01
			b.AddUint16(ExtensionECH)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8(InnerECHExtByte)
			})
		})
	})
	msg, err := b.Bytes()
	if err != nil {
		t.Fatalf("build inner: %v", err)
	}
	return msg
}

// sealInner emulates the client: HPKE-seal the encoded inner hello against
// the config, then build the outer ClientHello around it.
//
// outerSNI is the public name; outerExts are extra outer-only extensions
// (e.g. padding, ALPN) referenced through ech_outer_extensions.
func sealInner(t *testing.T, cfg *Config, innerMsg []byte, outerSNI string, outerRandom []byte, outerExts []RawExtension) []byte {
	t.Helper()

	kem, err := hpke.NewKEM(cfg.KEMID)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kem.NewPublicKey(cfg.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kdf, err := hpke.NewKDF(cfg.CipherSuites[0].KDFID)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := hpke.NewAEAD(cfg.CipherSuites[0].AEADID)
	if err != nil {
		t.Fatal(err)
	}
	info := append([]byte("tls ech\x00"), cfg.Raw...)
	enc, sender, err := hpke.NewSender(pub, kdf, aead, info)
	if err != nil {
		t.Fatal(err)
	}

	// encoded inner = inner body (strip 4-byte header) + zero padding to a
	// multiple of 32, mirroring encodeInnerClientHello.
	encodedInner := innerMsg[4:]
	if r := len(encodedInner) % 32; r != 0 {
		encodedInner = append(encodedInner, make([]byte, 32-r)...)
	}

	// Build outer hello with an all-zero encrypted_ch of the final ciphertext
	// length; the resulting outer body IS ClientHelloOuterAAD (RFC 9849 §5.2).
	// This mirrors crypto/tls's two-phase construction.
	zeroExt := outerECHExtBytes(cfg.CipherSuites[0].KDFID, cfg.CipherSuites[0].AEADID, cfg.ConfigID, enc, make([]byte, len(encodedInner)+16))
	placeholderOuter := buildOuterHello(t, outerSNI, outerRandom, outerExts, zeroExt)
	aad := placeholderOuter[4:]
	ciphertext, err := sender.Seal(aad, encodedInner)
	if err != nil {
		t.Fatal(err)
	}

	// Second phase: swap the zero payload for the real ciphertext. All lengths
	// are unchanged, so the second serialization is byte-identical apart from
	// the payload bytes — AAD therefore stays valid.
	realExt := outerECHExtBytes(cfg.CipherSuites[0].KDFID, cfg.CipherSuites[0].AEADID, cfg.ConfigID, enc, ciphertext)
	return buildOuterHello(t, outerSNI, outerRandom, outerExts, realExt)
}

func outerECHExtBytes(kdfID, aeadID uint16, configID uint8, enc, payload []byte) RawExtension {
	var b cryptobyte.Builder
	b.AddUint8(OuterECHExtByte)
	b.AddUint16(kdfID)
	b.AddUint16(aeadID)
	b.AddUint8(configID)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(enc) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
	data, _ := b.Bytes()
	return RawExtension{Type: ExtensionECH, Data: data}
}

func buildOuterHello(t *testing.T, sni string, random []byte, exts []RawExtension, echExt RawExtension) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(TypeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8(0) // session id
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x1301)
			b.AddUint16(0x1303)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			// outer SNI (public name)
			b.AddUint16(ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(sni))
					})
				})
			})
			b.AddUint16(ExtensionSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(0x0304)
				})
			})
			for _, e := range exts {
				b.AddUint16(e.Type)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Data) })
			}
			// ECH extension goes last by convention.
			b.AddUint16(echExt.Type)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(echExt.Data) })
		})
	})
	msg, err := b.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestRoundTrip(t *testing.T) {
	cfg, err := NewKeyPair(nil, KEMX25519HKDFSHA256, 7, "public.example", 64, DefaultCipherSuites)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDecrypter([]*Config{cfg})
	if err != nil {
		t.Fatal(err)
	}

	innerRandom := bytes32(0x11)
	outerRandom := bytes32(0x22)
	inner := buildInnerClientHello(t, "secret.therapy.example", innerRandom,
		[]uint16{ExtensionSupportedVersions})

	// Outer-only extension referenced from the inner hello. Its bytes must be
	// substituted back during reconstruction.
	outerExts := []RawExtension{
		{Type: ExtensionPadding, Data: make([]byte, 16)},
	}
	outer := sealInner(t, cfg, inner, "public.example", outerRandom, outerExts)

	res, err := d.Handle(outer)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	if res.Outcome != OutcomeAccepted {
		t.Fatalf("want accepted, got %v reason=%v", res.Outcome, res.RejectReason)
	}
	if res.InnerSNI != "secret.therapy.example" {
		t.Fatalf("inner SNI = %q", res.InnerSNI)
	}
	if res.OuterSNI != "public.example" {
		t.Fatalf("outer SNI = %q", res.OuterSNI)
	}
	// Reconstructed inner hello must parse and carry the substituted outer
	// extension (supported_versions referenced via ech_outer_extensions).
	recon, err := ParseClientHello(res.Inner)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range recon.Extensions {
		if e.Type == ExtensionSupportedVersions {
			found = true
		}
	}
	if !found {
		t.Fatal("reconstructed inner hello lost supported_versions")
	}
	if !recon.IsInnerECH {
		t.Fatal("reconstructed inner hello missing inner ECH marker")
	}
}

func TestPlainAndReject(t *testing.T) {
	cfg, _ := NewKeyPair(nil, KEMX25519HKDFSHA256, 1, "public.example", 0, DefaultCipherSuites)
	d, _ := NewDecrypter([]*Config{cfg})

	// Plain ClientHello (no ECH) -> passthrough.
	plain := buildOuterHello(t, "public.example", bytes32(3), nil,
		RawExtension{Type: 0x1234, Data: []byte("dummy")})
	// Strip the dummy extension off by rebuilding without ECH: easiest is to
	// parse then assert no ECH. Build a minimal no-ECH hello instead.
	plain = buildPlainHello("legacy.example", bytes32(4))
	res, err := d.Handle(plain)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != OutcomePlain {
		t.Fatalf("want plain, got %v", res.Outcome)
	}

	// ECH hello encrypted to a different key -> reject, not error.
	other, _ := NewKeyPair(nil, KEMX25519HKDFSHA256, 2, "public.example", 0, DefaultCipherSuites)
	inner := buildInnerClientHello(t, "secret.example", bytes32(5), nil)
	outer := sealInner(t, other, inner, "public.example", bytes32(6), nil)
	res, err = d.Handle(outer)
	if err != nil {
		t.Fatalf("reject path must not error: %v", err)
	}
	if res.Outcome != OutcomeRejected || res.RejectReason == nil {
		t.Fatalf("want rejected with reason, got %v", res.Outcome)
	}
}

func buildPlainHello(sni string, random []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(TypeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x1301) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ExtensionSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
			})
			b.AddUint16(ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(sni)) })
				})
			})
		})
	})
	msg, _ := b.Bytes()
	return msg
}

func bytes32(fill byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill
	}
	return b
}
