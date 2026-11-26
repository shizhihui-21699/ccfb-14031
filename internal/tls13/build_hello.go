package tls13

import (
	"crypto/hpke"

	"echfront/internal/ech"

	"golang.org/x/crypto/cryptobyte"
)

type extBuilder struct {
	typ  uint16
	data []byte
}

// buildClientHelloBody serializes the ClientHello body fields. extAppender
// adds any caller-specific extensions (inner ECH byte, outer ECH payload,
// ech_outer_extensions, padding...) after the common block.
func (c *Client) buildClientHello(serverName string, exts []extBuilder) []byte {
	var b cryptobyte.Builder
	b.AddUint8(1) // ClientHello
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(c.random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c.sessionID) })

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(TLS_AES_128_GCM_SHA256)
			b.AddUint16(TLS_CHACHA20_POLY1305_SHA256)
			b.AddUint16(TLS_AES_256_GCM_SHA384)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			c.writeCommonExtensions(b, serverName)
			for _, e := range exts {
				b.AddUint16(e.typ)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.data) })
			}
		})
	})
	msg, _ := b.Bytes()
	return msg
}

func (c *Client) writeCommonExtensions(b *cryptobyte.Builder, serverName string) {
	// SNI
	b.AddUint16(ExtServerName)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint8(0)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes([]byte(serverName))
			})
		})
	})
	// supported_versions
	b.AddUint16(ExtSupportedVersions)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
	})
	// supported_groups
	b.AddUint16(ExtSupportedGroups)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(X25519) })
	})
	// signature_algorithms
	b.AddUint16(ExtSigAlgorithms)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ECDSAP256SHA256)
			b.AddUint16(RSAPSSRSASHA256)
			b.AddUint16(Ed25519Scheme)
		})
	})
	// key_share
	pub := c.x25519Priv.PublicKey().Bytes()
	b.AddUint16(ExtKeyShare)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(X25519)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(pub) })
		})
	})
}

// buildECHClientHello produces (inner ClientHello message, outer TLS record).
// Per RFC 9849 the inner and outer hellos share random, session id, key share
// and cipher suites; the inner hello only carries the sensitive SNI, an
// ech_outer_extensions reference list, and the inner ECH marker byte.
func (c *Client) buildECHClientHello(p ClientParams) (innerMsg, outerRecord []byte, err error) {
	c.innerRandom = append([]byte(nil), c.random...)

	outerRefs := func() []byte {
		var refs cryptobyte.Builder
		refs.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(ExtSupportedVersions)
			b.AddUint16(ExtSupportedGroups)
			b.AddUint16(ExtSigAlgorithms)
			b.AddUint16(ExtKeyShare)
		})
		d, _ := refs.Bytes()
		return d
	}()

	innerMsg = c.buildInnerClientHello(p.ServerName, outerRefs)

	// HPKE seal.
	cfg := c.echConfig
	kem, err := hpke.NewKEM(cfg.KEMID)
	if err != nil {
		return nil, nil, err
	}
	pub, err := kem.NewPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	kdf, err := hpke.NewKDF(cfg.CipherSuites[0].KDFID)
	if err != nil {
		return nil, nil, err
	}
	aead, err := hpke.NewAEAD(cfg.CipherSuites[0].AEADID)
	if err != nil {
		return nil, nil, err
	}
	info := append([]byte("tls ech\x00"), cfg.Raw...)
	enc, sender, err := hpke.NewSender(pub, kdf, aead, info)
	if err != nil {
		return nil, nil, err
	}

	// Encoded inner = body + zero padding to 32-byte multiple.
	encodedInner := innerMsg[4:]
	if r := len(encodedInner) % 32; r != 0 {
		encodedInner = append(encodedInner, make([]byte, 32-r)...)
	}

	// Two-phase outer: zero payload for AAD, then real ciphertext.
	zeroPayload := make([]byte, len(encodedInner)+16)
	zeroExt := outerECHExt(cfg, enc, zeroPayload)
	placeholderOuter := c.buildOuter(cfg.PublicName, zeroExt)
	ciphertext, err := sender.Seal(placeholderOuter[4:], encodedInner)
	if err != nil {
		return nil, nil, err
	}
	realExt := outerECHExt(cfg, enc, ciphertext)
	outerMsg := c.buildOuter(cfg.PublicName, realExt)

	c.lastOuterCH = outerMsg
	return innerMsg, wrapRecord(RecordHandshake, outerMsg), nil
}

// buildInnerClientHello builds a compact ClientHelloInner: shared header
// fields (random, session id, cipher suites, compression) plus only the
// sensitive SNI, the outer-extension references, and the inner ECH marker.
func (c *Client) buildInnerClientHello(serverName string, outerRefs []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(1)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(c.random) // shared with outer
		b.AddUint8(0)        // inner legacy_session_id is empty (RFC 9849 §6.1)

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(TLS_AES_128_GCM_SHA256)
			b.AddUint16(TLS_CHACHA20_POLY1305_SHA256)
			b.AddUint16(TLS_AES_256_GCM_SHA384)
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			// Sensitive SNI lives only in the inner hello.
			b.AddUint16(ExtServerName)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(serverName))
					})
				})
			})
			b.AddUint16(ExtECHOuterExts)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(outerRefs) })
			b.AddUint16(ExtECH)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint8(ech.InnerECHExtByte)
			})
		})
	})
	msg, _ := b.Bytes()
	return msg
}

func (c *Client) buildOuter(publicName string, echExt extBuilder) []byte {
	// The outer hello holds all shared extensions (versions, groups, sigalgs,
	// key share), the public-name SNI, padding and the ECH extension.
	return c.buildClientHello(publicName, []extBuilder{
		{typ: ExtPadding, data: make([]byte, 8)},
		echExt,
	})
}

func outerECHExt(cfg *ech.Config, enc, payload []byte) extBuilder {
	var b cryptobyte.Builder
	b.AddUint8(ech.OuterECHExtByte)
	b.AddUint16(cfg.CipherSuites[0].KDFID)
	b.AddUint16(cfg.CipherSuites[0].AEADID)
	b.AddUint8(cfg.ConfigID)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(enc) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(payload) })
	data, _ := b.Bytes()
	return extBuilder{typ: ExtECH, data: data}
}
