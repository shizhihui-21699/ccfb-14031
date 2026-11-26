package ech

import (
	"crypto"
	"crypto/hkdf"
)

// TLS 1.3 handshake label prefix (RFC 8446 §7.1).
const tls13LabelPrefix = "tls13 "

// HKDFExpandLabel implements Derive-Secret's labeled expansion:
//
//	HKDF-Expand-Label(Secret, Label, Context, Length) =
//	  HKDF-Expand(Secret, HkdfLabel, Length)
//	HkdfLabel = u16 length || u8 label_len || ("tls13 " + Label)
//	          || u8 context_len || Context
func HKDFExpandLabel(h crypto.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := tls13LabelPrefix + label
	return hkdf.Expand(h.New, secret, string(encodeHkdfLabel(fullLabel, context, length)), length)
}

// HKDFExtract wraps HKDF-Extract.
func HKDFExtract(h crypto.Hash, secret, salt []byte) ([]byte, error) {
	return hkdf.Extract(h.New, secret, salt)
}

func encodeHkdfLabel(label string, context []byte, length int) []byte {
	// Max label length in TLS 1.3 is 255 incl. prefix; all labels we use fit.
	buf := make([]byte, 0, 2+1+len(label)+1+len(context))
	buf = appendU16(buf, uint16(length))
	buf = append(buf, byte(len(label)))
	buf = append(buf, label...)
	buf = append(buf, byte(len(context)))
	buf = append(buf, context...)
	return buf
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

// transcriptHash is a convenience wrapper around a hash constructor.
func transcriptHash(h crypto.Hash, messages ...[]byte) []byte {
	hh := h.New()
	for _, m := range messages {
		hh.Write(m)
	}
	return hh.Sum(nil)
}

// AcceptConfirmation computes the 8-byte ECH accept confirmation placed in the
// last 8 bytes of ServerHello.random, for the ordinary (non-HRR) path.
//
// Per RFC 9849 §7.2:
//
//	confirm_transcript = Hash(ClientHelloOuterAAD || ServerHelloECH)
//	secret            = HKDF-Extract(salt="", IKM=ClientHelloInner.random)
//	confirmation      = HKDF-Expand-Label(secret, "ech accept confirmation",
//	                                      confirm_transcript, 8)
//
// serverHelloECH is the ServerHello handshake message with the last 8 bytes of
// its random field set to zero (the slot the confirmation will occupy).
// h is the negotiated cipher suite's hash (SHA-256 for the default suites).
func AcceptConfirmation(h crypto.Hash, outerAAD, innerRandom, serverHelloECH []byte) ([]byte, error) {
	prk, err := HKDFExtract(h, innerRandom, nil)
	if err != nil {
		return nil, err
	}
	transcript := transcriptHash(h, outerAAD, serverHelloECH)
	return HKDFExpandLabel(h, prk, "ech accept confirmation", transcript, 8)
}

// HRRAcceptConfirmation computes the confirmation carried in the
// HelloRetryRequest's ECH extension (RFC 9849 §7.2.1).
//
// After the standard HRR transcript is built from the first ClientHello
// (double-hashed message_hash), the HRR message itself is appended:
//
//	secret       = HKDF-Extract(salt="", IKM=ClientHelloInner.random)
//	confirmation = HKDF-Expand-Label(secret,
//	                "hrr ech accept confirmation",
//	                Hash(HRR_transcript || HelloRetryRequestECH), 8)
//
// hrrTranscript is the transcript state immediately before the HRR is
// appended: the synthetic message_hash handshake message per RFC 8446 §4.4.1.
// helloRetryRequestECH is the full HRR handshake message whose
// encrypted_client_hello extension body is an 8-byte zero placeholder.
func HRRAcceptConfirmation(h crypto.Hash, hrrTranscript, innerRandom, helloRetryRequestECH []byte) ([]byte, error) {
	prk, err := HKDFExtract(h, innerRandom, nil)
	if err != nil {
		return nil, err
	}
	hh := h.New()
	hh.Write(hrrTranscript)
	hh.Write(helloRetryRequestECH)
	context := hh.Sum(nil)
	return HKDFExpandLabel(h, prk, "hrr ech accept confirmation", context, 8)
}

// ApplyAcceptConfirmation overwrites the last 8 bytes of a 32-byte ServerHello
// random with the computed confirmation.
func ApplyAcceptConfirmation(random, confirmation []byte) {
	copy(random[len(random)-8:], confirmation)
}
