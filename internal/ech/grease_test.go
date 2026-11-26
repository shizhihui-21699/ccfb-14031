package ech

import (
	"testing"

	"golang.org/x/crypto/cryptobyte"
)

// TestGREASEAndSpoofedECH verifies the frontend tolerates clients that send
// GREASE / spoofed ECH extensions (RFC 8701 + RFC 9849 §7.2.2). A GREASE ECH
// extension has an unknown leading byte and must be treated as "no ECH", never
// crash the decrypter, and never leak an alert that distinguishes it.
func TestGREASEAndSpoofedECH(t *testing.T) {
	cfg, _ := NewKeyPair(nil, KEMX25519HKDFSHA256, 1, "public.example", 0, DefaultCipherSuites)
	d, _ := NewDecrypter([]*Config{cfg})

	// 1) A GREASE ECH extension: valid extension type 0xfe0d but a body whose
	// first byte is neither 0 (outer) nor 1 (inner). Real browsers send these
	// so middleboxes can't distinguish ECH-capable clients.
	greaseBody := []byte{0x7a, 0x00, 0x01, 0x00, 0x01, 0x00}
	greaseCH := buildHelloWithECH(t, "public.example", bytes32(9), greaseBody)
	res, err := d.Handle(greaseCH)
	if err != nil {
		t.Fatalf("GREASE ECH must not return a hard error: %v", err)
	}
	if res.Outcome != OutcomeRejected {
		t.Fatalf("GREASE ECH with bad tag should reject, got %v", res.Outcome)
	}

	// 2) An inner-marker hello (single byte 0x01) presented at the frontend is
	// invalid input and must reject rather than panic.
	innerCH := buildHelloWithECH(t, "public.example", bytes32(10), []byte{InnerECHExtByte})
	res, err = d.Handle(innerCH)
	if err != nil {
		t.Fatalf("inner-marker must not hard-error: %v", err)
	}
	if res.Outcome != OutcomeRejected {
		t.Fatalf("inner-marker should reject, got %v", res.Outcome)
	}

	// 3) GREASE values inside supported_versions must be ignored when checking
	// for TLS 1.3. Build a hello whose version list is [GREASE, TLS1.3].
	ch := ParseMust(t, buildPlainHelloWithGREASEVersion("public.example", bytes32(11)))
	if !ch.OffersTLS13() {
		t.Fatal("TLS 1.3 offer hidden behind a GREASE version was missed")
	}

	// 4) GREASE cipher-suite / extension entries elsewhere must not break
	// outer AAD construction on a genuinely-encrypted hello.
	inner := buildInnerClientHello(t, "secret.example", bytes32(12),
		[]uint16{ExtensionSupportedVersions})
	outer := sealInner(t, cfg, inner, "public.example", bytes32(13),
		[]RawExtension{{Type: ExtensionPadding, Data: make([]byte, 16)}})
	res, err = d.Handle(outer)
	if err != nil {
		t.Fatalf("encrypted hello with padding ext failed: %v", err)
	}
	if res.Outcome != OutcomeAccepted || res.InnerSNI != "secret.example" {
		t.Fatalf("want accepted secret.example, got %v %q", res.Outcome, res.InnerSNI)
	}
}

func buildHelloWithECH(t *testing.T, sni string, random, echData []byte) []byte {
	t.Helper()
	return buildPlainHelloWithExts(sni, random, []RawExtension{
		{Type: ExtensionECH, Data: echData},
	})
}

func ParseMust(t *testing.T, msg []byte) *ClientHello {
	t.Helper()
	ch, err := ParseClientHello(msg)
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

// buildPlainHelloWithExts builds a TLS 1.3 ClientHello with arbitrary exts.
func buildPlainHelloWithExts(sni string, random []byte, exts []RawExtension) []byte {
	var b cryptobyte.Builder
	b.AddUint8(TypeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x1301) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ExtensionServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(sni)) })
				})
			})
			for _, e := range exts {
				b.AddUint16(e.Type)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Data) })
			}
		})
	})
	msg, _ := b.Bytes()
	return msg
}

// buildPlainHelloWithGREASEVersion emits supported_versions = [GREASE, TLS1.3].
func buildPlainHelloWithGREASEVersion(sni string, random []byte) []byte {
	var sv cryptobyte.Builder
	sv.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0a0a) // GREASE
		b.AddUint16(0x0304) // TLS 1.3
	})
	svData, _ := sv.Bytes()
	return buildPlainHelloWithExts(sni, random, []RawExtension{
		{Type: ExtensionSupportedVersions, Data: svData},
	})
}
