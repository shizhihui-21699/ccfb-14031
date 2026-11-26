package proxy

import (
	"crypto/hpke"
	"testing"

	"echfront/internal/ech"

	"golang.org/x/crypto/cryptobyte"
)

// plainClientHelloRecord builds one TLS record carrying a minimal plaintext
// (no-ECH) TLS 1.3 ClientHello for sni.
func plainClientHelloRecord(sni string) []byte {
	var b cryptobyte.Builder
	b.AddUint8(1) // ClientHello
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(make([]byte, 32)) // random
		b.AddUint8(0)                // session id
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x1301) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			// supported_versions
			b.AddUint16(ech.ExtensionSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
			})
			// SNI
			b.AddUint16(ech.ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(sni)) })
				})
			})
		})
	})
	msg, _ := b.Bytes()
	return wrapAsRecord(msg)
}

// buildECHOuterRecord returns (inner hello message, outer TLS record) using
// the ech package's own HPKE primitives through a small client simulation.
func buildECHOuterRecord(t *testing.T, cfg *ech.Config, innerSNI, publicName string) ([]byte, []byte) {
	t.Helper()
	random := make([]byte, 32)
	for i := range random {
		random[i] = byte(i)
	}

	// Inner hello: sensitive SNI, outer-ext refs, inner ECH marker.
	inner := buildInner(t, innerSNI, random)

	kem, err := hpke.NewKEM(cfg.KEMID)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := kem.NewPublicKey(cfg.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kdf, _ := hpke.NewKDF(cfg.CipherSuites[0].KDFID)
	aead, _ := hpke.NewAEAD(cfg.CipherSuites[0].AEADID)
	info := append([]byte("tls ech\x00"), cfg.Raw...)
	enc, sender, err := hpke.NewSender(pub, kdf, aead, info)
	if err != nil {
		t.Fatal(err)
	}
	encoded := inner[4:]
	if r := len(encoded) % 32; r != 0 {
		encoded = append(encoded, make([]byte, 32-r)...)
	}

	zeroExt := outerExtBytes(cfg, enc, make([]byte, len(encoded)+16))
	placeholder := buildOuter(t, publicName, random, zeroExt)
	ct, err := sender.Seal(placeholder[4:], encoded)
	if err != nil {
		t.Fatal(err)
	}
	realExt := outerExtBytes(cfg, enc, ct)
	outerMsg := buildOuter(t, publicName, random, realExt)
	return inner, wrapAsRecord(outerMsg)
}

func buildInner(t *testing.T, sni string, random []byte) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(1)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x1301)
			b.AddUint16(0x1303)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ech.ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(sni)) })
				})
			})
			b.AddUint16(ech.ExtensionECHOuterExtensions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16(ech.ExtensionSupportedVersions)
				})
			})
			b.AddUint16(ech.ExtensionECH)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(ech.InnerECHExtByte) })
		})
	})
	msg, _ := b.Bytes()
	return msg
}

func buildOuter(t *testing.T, sni string, random []byte, echExt ech.RawExtension) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(1)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x1301)
			b.AddUint16(0x1303)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ech.ExtensionSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
			})
			b.AddUint16(ech.ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(sni)) })
				})
			})
			b.AddUint16(echExt.Type)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(echExt.Data) })
		})
	})
	msg, _ := b.Bytes()
	return msg
}

func outerExtBytes(cfg *ech.Config, enc, payload []byte) ech.RawExtension {
	var b cryptobyte.Builder
	b.AddUint8(ech.OuterECHExtByte)
	b.AddUint16(cfg.CipherSuites[0].KDFID)
	b.AddUint16(cfg.CipherSuites[0].AEADID)
	b.AddUint8(cfg.ConfigID)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(enc) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
	data, _ := b.Bytes()
	return ech.RawExtension{Type: ech.ExtensionECH, Data: data}
}

func wrapAsRecord(handshakeMsg []byte) []byte {
	out := make([]byte, 5+len(handshakeMsg))
	out[0] = 22
	out[1], out[2] = 0x03, 0x01
	out[3], out[4] = byte(len(handshakeMsg)>>8), byte(len(handshakeMsg))
	copy(out[5:], handshakeMsg)
	return out
}
