// Package tls13 is a compact TLS 1.3 handshake engine implementing just
// enough of RFC 8446 to:
//
//   - complete a server handshake with ECH accepted (accept confirmation in
//     ServerHello.random, inner/outer transcript switch) or rejected
//     (retry_configs in EncryptedExtensions), and
//   - drive a matching test client so the whole flow is unit-testable and
//     interop-checkable against crypto/tls and OpenSSL.
//
// It is not a general-purpose TLS stack: session resumption, PSK, client auth,
// post-quantum groups and TLS 1.2 are intentionally out of scope.
package tls13

import (
	"crypto"
	"crypto/cipher"
	"crypto/hkdf"
	"hash"
)

// Cipher suite IDs (RFC 8446 Appendix B.4).
const (
	TLS_AES_128_GCM_SHA256       uint16 = 0x1301
	TLS_AES_256_GCM_SHA384       uint16 = 0x1302
	TLS_CHACHA20_POLY1305_SHA256 uint16 = 0x1303
)

// NamedGroup X25519 (RFC 8446 §4.2.7).
const X25519 uint16 = 0x001d

// Suite bundles the parameters of one TLS 1.3 cipher suite.
type Suite struct {
	ID     uint16
	Hash   crypto.Hash
	KeyLen int
	// newAEAD builds an AEAD from a traffic key. Nonce construction is
	// uniform across the supported AEADs.
	newAEAD func(key []byte) (cipher.AEAD, error)
}

// SuitesByID lists the supported suites keyed by wire ID.
var SuitesByID = map[uint16]*Suite{
	TLS_AES_128_GCM_SHA256: {
		ID: TLS_AES_128_GCM_SHA256, Hash: crypto.SHA256, KeyLen: 16,
		newAEAD: newAESGCM,
	},
	TLS_AES_256_GCM_SHA384: {
		ID: TLS_AES_256_GCM_SHA384, Hash: crypto.SHA384, KeyLen: 32,
		newAEAD: newAESGCM,
	},
	TLS_CHACHA20_POLY1305_SHA256: {
		ID: TLS_CHACHA20_POLY1305_SHA256, Hash: crypto.SHA256, KeyLen: 32,
		newAEAD: newChaCha,
	},
}

// PreferenceOrder is the server's suite preference.
var PreferenceOrder = []uint16{TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_256_GCM_SHA384}

// expandLabel implements HKDF-Expand-Label exactly as RFC 8446 defines it.
//
// A nil/empty context is encoded with a zero context length. This matches
// crypto/tls's tls13.ExpandLabel, which writes len(context) directly and does
// NOT substitute Hash(""). The empty-transcript-hash substitution is the job
// of Derive-Secret alone (see deriveSecret); the "key"/"iv"/"finished" labels
// genuinely use a zero-length context per RFC 8446 §7.3.
func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	hkdfLabel := encodeHkdfLabel(full, context, length)
	out, err := hkdf.Expand(h, secret, string(hkdfLabel), length)
	if err != nil {
		panic("tls13: hkdf expand: " + err.Error())
	}
	return out
}

func extract(h func() hash.Hash, secret, salt []byte) []byte {
	out, err := hkdf.Extract(h, secret, salt)
	if err != nil {
		panic("tls13: hkdf extract: " + err.Error())
	}
	return out
}

func encodeHkdfLabel(label string, context []byte, length int) []byte {
	b := make([]byte, 0, 2+1+len(label)+1+len(context))
	b = appendU16(b, uint16(length))
	b = append(b, byte(len(label)))
	b = append(b, label...)
	b = append(b, byte(len(context)))
	b = append(b, context...)
	return b
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// EarlySecret = HKDF-Extract(0, PSK). For non-PSK handshakes PSK is a
// hash-length zero string (RFC 8446 §7.1).
func earlySecret(s *Suite) []byte {
	return extract(s.Hash.New, make([]byte, s.Hash.Size()), nil)
}

// handshakeSecret = Derive-Secret(Derived-from-Early, "derived", "") then
// extract with the (EC)DHE shared key.
type handshakeKeys struct {
	clientHandshakeTraffic []byte
	serverHandshakeTraffic []byte
}

func deriveHandshakeKeys(s *Suite, early, shared []byte) *handshakeKeys {
	// "derived" is a Derive-Secret with an empty transcript, so the context is
	// Hash("") (handled inside deriveSecret), not a zero-length HKDF context.
	derived := deriveSecret(s, early, "derived", nil)
	handshakeSecret := extract(s.Hash.New, shared, derived)
	cHTS := deriveSecret(s, handshakeSecret, "c hs traffic", nil)
	sHTS := deriveSecret(s, handshakeSecret, "s hs traffic", nil)
	return &handshakeKeys{cHTS, sHTS}
}

// deriveSecret implements TLS 1.3 Derive-Secret (RFC 8446 §7.1). A nil
// transcript means the hash of the empty string, Hash("") — NOT a zero-filled
// buffer. This matches crypto/tls's deriveSecret(transcript=nil).
func deriveSecret(s *Suite, secret []byte, label string, transcriptHash []byte) []byte {
	if transcriptHash == nil {
		transcriptHash = s.Hash.New().Sum(nil)
	}
	return expandLabel(s.Hash.New, secret, label, transcriptHash, s.Hash.Size())
}

type applicationKeys struct {
	clientAppTraffic []byte
	serverAppTraffic []byte
	exporterMaster   []byte
}

func deriveApplicationKeys(s *Suite, handshakeSecret, transcriptHash []byte) *applicationKeys {
	// Master Secret = HKDF-Extract(0, Derive-Secret(HS, "derived", "")); the nil
	// salt is normalized to hash-length zeros by hkdf.Extract's caller extract.
	zero := make([]byte, s.Hash.Size())
	derived := deriveSecret(s, handshakeSecret, "derived", nil)
	masterSecret := extract(s.Hash.New, zero, derived)
	cATS := deriveSecret(s, masterSecret, "c ap traffic", transcriptHash)
	sATS := deriveSecret(s, masterSecret, "s ap traffic", transcriptHash)
	exp := deriveSecret(s, masterSecret, "exp master", transcriptHash)
	return &applicationKeys{cATS, sATS, exp}
}

// trafficKey expands a traffic secret into key + iv (RFC 8446 §7.3).
type trafficKey struct {
	key []byte
	iv  []byte
}

func (s *Suite) trafficKey(secret []byte) *trafficKey {
	key := expandLabel(s.Hash.New, secret, "key", nil, s.KeyLen)
	iv := expandLabel(s.Hash.New, secret, "iv", nil, 12)
	return &trafficKey{key, iv}
}

// finishedKey derives the Finished MAC key.
func (s *Suite) finishedKey(secret []byte) []byte {
	return expandLabel(s.Hash.New, secret, "finished", nil, s.Hash.Size())
}

// finishedMAC = HMAC(finished_key, Transcript-Hash(...)).
func (s *Suite) finishedMAC(finishedKey, transcriptHash []byte) []byte {
	return hmacSHA(s.Hash.New, finishedKey, transcriptHash)
}
