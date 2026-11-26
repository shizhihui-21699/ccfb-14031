package ech

import (
	"crypto/hpke"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// Outcome classifies what the frontend should do with a connection.
type Outcome int

const (
	// OutcomePlain means the ClientHello had no ECH extension: forward it
	// untouched. Old browsers land here and behave exactly as before.
	OutcomePlain Outcome = iota
	// OutcomeAccepted means ECH decryption and inner validation succeeded:
	// route by the inner SNI and forward the inner ClientHello.
	OutcomeAccepted
	// OutcomeRejected means the client attempted ECH but it could not be
	// accepted: the outer handshake must complete and carry retry configs.
	OutcomeRejected
)

// Result is the frontend-facing decision for one ClientHello.
type Result struct {
	Outcome Outcome
	// Inner is the reconstructed ClientHelloInner handshake message (with
	// 4-byte header), ready to forward to the backend on accept.
	Inner []byte
	// InnerSNI is the decrypted target site name.
	InnerSNI string
	// OuterSNI is the cleartext public name.
	OuterSNI string
	// RejectReason is populated on OutcomeRejected for logging.
	RejectReason error
	// SelectedConfig points at the config that decrypted the hello.
	SelectedConfig *Config
	// hpke recipient, retained because a HelloRetryRequest triggers a second
	// ECH payload that reuses the same HPKE context/nonce sequence.
	recipient *hpke.Recipient
	outer     *ClientHello
}

// OuterRaw returns the complete outer ClientHello handshake message (with
// its 4-byte header) as received on the wire.
func (r *Result) OuterRaw() []byte {
	if r.outer == nil {
		return nil
	}
	return r.outer.Raw
}

// Decrypter holds the server's ECH keys and performs trial decryption. It is
// safe for concurrent use: HPKE recipients are created per connection while
// the key material itself is read-only after construction.
type Decrypter struct {
	configs []*Config
}

// NewDecrypter builds a Decrypter from parsed configs carrying private keys.
func NewDecrypter(configs []*Config) (*Decrypter, error) {
	if len(configs) == 0 {
		return nil, errors.New("ech: no ECH configs supplied")
	}
	for _, c := range configs {
		if err := c.instantiate(); err != nil {
			return nil, err
		}
	}
	return &Decrypter{configs: configs}, nil
}

// RetryConfigList returns the wire ECHConfigList to embed in the reject
// EncryptedExtensions. retryConfigs selects which keys are advertised (those
// flagged by the operator); when empty, every current config is offered.
func (d *Decrypter) RetryConfigList(retryConfigs []*Config) ([]byte, error) {
	chosen := retryConfigs
	if len(chosen) == 0 {
		chosen = d.configs
	}
	return ConfigList(chosen)
}

// Handle inspects an outer ClientHello and returns the routing decision.
//
// It never returns a handshake alert for a decryptable-but-invalid ECH flow
// directly: the caller decides whether to speak TLS itself (terminate mode) or
// hand the raw outer hello to a reject backend (split mode).
func (d *Decrypter) Handle(outerMsg []byte) (*Result, error) {
	outer, err := ParseClientHello(outerMsg)
	if err != nil {
		return nil, err
	}

	res := &Result{
		OuterSNI: outer.ServerName,
		outer:    outer,
	}

	if !outer.HasECH {
		res.Outcome = OutcomePlain
		return res, nil
	}
	// An inner hello presented directly, or a GREASE/spoofed ECH body, cannot
	// be decrypted: classify as a reject so the outer handshake still runs.
	if outer.IsInnerECH {
		res.Outcome = OutcomeRejected
		res.RejectReason = errInvalidECHExt
		return res, nil
	}
	if outer.InvalidECH {
		res.Outcome = OutcomeRejected
		res.RejectReason = outer.echParseErr
		return res, nil
	}
	if !outer.OffersTLS13() {
		// ECH is only defined for TLS 1.3; reject so the client retries without.
		res.Outcome = OutcomeRejected
		res.RejectReason = errors.New("ech: ECH offered without TLS 1.3")
		return res, nil
	}

	aad, err := outer.OuterAAD()
	if err != nil {
		res.Outcome = OutcomeRejected
		res.RejectReason = err
		return res, nil
	}
	aadBody := aad[4:] // HPKE AAD is the ClientHello body (RFC 9849 §5.2)

	// Trial decryption: every config is a candidate; the first that opens the
	// AEAD and yields a valid inner hello wins. Constant-time behavior across
	// configs is not achievable at this layer, but decryption itself uses
	// constant-time AEAD primitives and failures are indistinguishable to the
	// client (they all look like an ordinary reject).
	var firstErr error
	for _, cfg := range d.configs {
		if cfg.MandatoryExtensionPresent() {
			continue
		}
		if !cfg.SupportsSuite(outer.ECH.KDFID, outer.ECH.AEADID) {
			continue
		}
		kdf, err := hpke.NewKDF(outer.ECH.KDFID)
		if err != nil {
			continue
		}
		aead, err := hpke.NewAEAD(outer.ECH.AEADID)
		if err != nil {
			continue
		}
		// info = "tls ech" 0x00 || ECHConfig (RFC 9849 §5.1), the config
		// exactly as published, which is why Raw is preserved byte-for-byte.
		info := make([]byte, 0, 8+len(cfg.Raw))
		info = append(info, 't', 'l', 's', ' ', 'e', 'c', 'h', 0)
		info = append(info, cfg.Raw...)

		recipient, err := hpke.NewRecipient(outer.ECH.Enc, cfg.key, kdf, aead, info)
		if err != nil {
			firstErr = err
			continue
		}
		encodedInner, err := recipient.Open(aadBody, outer.ECH.Payload)
		if err != nil {
			firstErr = err
			continue
		}

		innerMsg, err := ReconstructInner(outer, encodedInner)
		if err != nil {
			// HPKE opened but the inner hello is invalid: this must be
			// rejected (and per spec is an illegal_parameter-class failure).
			firstErr = err
			res.Outcome = OutcomeRejected
			res.RejectReason = fmt.Errorf("ech: invalid inner ClientHello: %w", err)
			return res, nil
		}

		innerCH, err := ParseClientHello(innerMsg)
		if err != nil {
			res.Outcome = OutcomeRejected
			res.RejectReason = err
			return res, nil
		}

		res.Outcome = OutcomeAccepted
		res.Inner = innerMsg
		res.InnerSNI = innerCH.ServerName
		res.SelectedConfig = cfg
		res.recipient = recipient
		return res, nil
	}

	res.Outcome = OutcomeRejected
	if firstErr != nil {
		res.RejectReason = fmt.Errorf("ech: no matching config (%w)", firstErr)
	} else {
		res.RejectReason = errors.New("ech: no matching config (ciphersuite or config id)")
	}
	return res, nil
}

// ReconstructInner rebuilds the full ClientHelloInner handshake message from
// its decrypted encoded form and the outer hello, implementing the
// reconstruction procedure of RFC 9849 Appendix A.
//
// The encoded inner hello lacks its 4-byte header and session id; its
// extensions may reference outer extensions through ech_outer_extensions,
// which must be substituted from the outer hello in strict order.
func ReconstructInner(outer *ClientHello, encodedInner []byte) ([]byte, error) {
	r := cryptobyte.String(encodedInner)
	var versionAndRandom []byte
	var innerSessionID, cipherSuites, compression []byte
	var innerExts cryptobyte.String
	if !r.ReadBytes(&versionAndRandom, 2+32) ||
		!readUint8LengthPrefixed(&r, &innerSessionID) ||
		len(innerSessionID) != 0 ||
		!readUint16LengthPrefixed(&r, &cipherSuites) ||
		!readUint8LengthPrefixed(&r, &compression) ||
		!r.ReadUint16LengthPrefixed(&innerExts) {
		return nil, errors.New("ech: malformed encoded ClientHelloInner")
	}
	// Any trailing bytes must be the all-zero padding block (RFC 9849 §6.1).
	for _, b := range r {
		if b != 0 {
			return nil, errors.New("ech: non-zero inner padding")
		}
	}

	// Parse outer extensions in wire order; Appendix A scans this list with a
	// cursor that never rewinds, so out-of-order or duplicate references fail.
	var b cryptobyte.Builder
	b.AddUint8(TypeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(versionAndRandom)
		// Inner session id is empty on the wire; the reconstructed hello uses
		// the outer session id so middleboxes expecting an echo still work.
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(outer.SessionID) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(cipherSuites) })
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(compression) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			seenOuterExts := false
			outerCursor := 0
			for !innerExts.Empty() {
				var extType uint16
				var data cryptobyte.String
				if !innerExts.ReadUint16(&extType) ||
					!innerExts.ReadUint16LengthPrefixed(&data) {
					b.SetError(errors.New("ech: malformed inner extensions"))
					return
				}

				if extType != ExtensionECHOuterExtensions {
					b.AddUint16(extType)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(data) })
					continue
				}
				if seenOuterExts {
					b.SetError(errors.New("ech: duplicate ech_outer_extensions"))
					return
				}
				seenOuterExts = true

				var refs cryptobyte.String
				if !data.ReadUint8LengthPrefixed(&refs) || !data.Empty() || refs.Empty() {
					b.SetError(errors.New("ech: malformed ech_outer_extensions"))
					return
				}
				for !refs.Empty() {
					var refType uint16
					if !refs.ReadUint16(&refType) {
						b.SetError(errors.New("ech: malformed outer extension reference"))
						return
					}
					if refType == ExtensionECH || refType == ExtensionECHOuterExtensions {
						b.SetError(errors.New("ech: illegal outer extension reference"))
						return
					}
					// Find the next matching outer extension starting at cursor.
					idx := -1
					for i := outerCursor; i < len(outer.Extensions); i++ {
						if outer.Extensions[i].Type == refType {
							idx = i
							break
						}
					}
					if idx < 0 {
						b.SetError(fmt.Errorf("ech: outer extension 0x%04x not found in order", refType))
						return
					}
					outerCursor = idx + 1
					b.AddUint16(outer.Extensions[idx].Type)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes(outer.Extensions[idx].Data)
					})
				}
			}
		})
	})

	msg, err := b.Bytes()
	if err != nil {
		return nil, err
	}

	// Post-reconstruction validation (RFC 9849 §6.1): the inner hello must
	// carry the inner ECH extension with a body of exactly one zero byte...
	// the single byte value 1 (InnerECHExtByte), and negotiate TLS 1.3.
	recon, err := ParseClientHello(msg)
	if err != nil {
		return nil, err
	}
	echOK := false
	for _, ext := range recon.Extensions {
		if ext.Type == ExtensionECH {
			if len(ext.Data) == 1 && ext.Data[0] == InnerECHExtByte {
				echOK = true
			}
			break
		}
	}
	if !echOK {
		return nil, errors.New("ech: reconstructed inner hello missing inner ECH extension")
	}
	if !recon.OffersTLS13() {
		return nil, errors.New("ech: inner hello does not offer TLS 1.3")
	}
	return msg, nil
}

// OpenSecondPayload decrypts the ECH payload of a post-HelloRetryRequest
// ClientHello using the retained HPKE recipient. The nonce counter continues
// from the first message, as required by RFC 9849 §7.2.
func (r *Result) OpenSecondPayload(secondOuterMsg []byte) ([]byte, error) {
	if r.recipient == nil {
		return nil, errors.New("ech: no accepted HPKE context for second ClientHello")
	}
	outer, err := ParseClientHello(secondOuterMsg)
	if err != nil {
		return nil, err
	}
	if !outer.HasECH || outer.IsInnerECH || outer.ECH == nil {
		return nil, errInvalidECHExt
	}
	aad, err := outer.OuterAAD()
	if err != nil {
		return nil, err
	}
	encoded, err := r.recipient.Open(aad[4:], outer.ECH.Payload)
	if err != nil {
		return nil, err
	}
	return ReconstructInner(outer, encoded)
}
