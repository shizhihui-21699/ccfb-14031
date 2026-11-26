package tls13

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
)

// buildServerHello constructs the ServerHello handshake message. The random
// argument has its last 8 bytes pre-zeroed when ECH is accepted so the caller
// can compute the accept confirmation against exactly these bytes.
func buildServerHello(random, sessionID []byte, suite *Suite, keyShare []byte) []byte {
	var b []byte
	b = appendU16(b, 0x0303) // legacy_version
	b = append(b, random...)
	b = append(b, byte(len(sessionID)))
	b = append(b, sessionID...)
	b = appendU16(b, suite.ID)
	b = append(b, 0) // legacy_compression_method = null (single byte value 0x00)
	// extensions
	var exts []byte
	// supported_versions in a ServerHello carries the bare 2-byte version;
	// unlike ClientHello there is no inner length prefix (RFC 8446 §4.2.1).
	exts = appendU16(exts, ExtSupportedVersions)
	exts = appendU16(exts, 2)
	exts = append(exts, 0x03, 0x04)
	exts = appendU16(exts, ExtKeyShare)
	ks := make([]byte, 2+2+len(keyShare))
	binary.BigEndian.PutUint16(ks, X25519)
	binary.BigEndian.PutUint16(ks[2:], uint16(len(keyShare)))
	copy(ks[4:], keyShare)
	exts = appendU16(exts, uint16(len(ks)))
	exts = append(exts, ks...)

	b = appendU16(b, uint16(len(exts)))
	b = append(b, exts...)
	return handshakeHeader(TypeServerHello, b)
}

// buildEncryptedExtensions builds the EE message, optionally carrying an ECH
// retry_configs extension (reject path) or an empty ECH extension marker is
// NOT used: on accept the ECH extension is simply absent from EE.
func buildEncryptedExtensions(retryConfigList []byte) []byte {
	var exts []byte
	// SNI ack extension (empty body) per RFC 6066 when SNI was negotiated.
	exts = appendU16(exts, ExtServerName)
	exts = appendU16(exts, 0)

	if len(retryConfigList) > 0 {
		exts = appendU16(exts, ExtECH)
		exts = appendU16(exts, uint16(len(retryConfigList)))
		exts = append(exts, retryConfigList...)
	}

	var body []byte
	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)
	return handshakeHeader(TypeEncryptedExt, body)
}

// buildCertificate constructs the TLS 1.3 Certificate handshake message
// (RFC 8446 §4.4.2): an empty certificate_request_context, a 3-byte-length
// certificate list, and per-entry cert_data with a 3-byte length prefix
// followed by a 2-byte-length (empty) extensions block.
func buildCertificate(chain [][]byte) []byte {
	var certEntries []byte
	for _, cert := range chain {
		certEntries = appendU24(certEntries, uint32(len(cert))) // 3-byte cert_data length
		certEntries = append(certEntries, cert...)
		certEntries = append(certEntries, 0, 0) // per-cert extensions, empty (2-byte len)
	}
	var body []byte
	body = append(body, 0) // certificate_request_context, empty (1-byte length 0)
	body = appendU24(body, uint32(len(certEntries)))
	body = append(body, certEntries...)
	return handshakeHeader(TypeCertificate, body)
}

func appendU24(b []byte, v uint32) []byte {
	return append(b, byte(v>>16), byte(v>>8), byte(v))
}

// buildCertificateVerify signs the TLS 1.3 transcript and returns the
// CertificateVerify handshake message.
func buildCertificateVerify(cred *Credential, transcriptHash []byte) ([]byte, error) {
	scheme := cred.SigScheme
	context := signatureContext("TLS 1.3, server CertificateVerify", transcriptHash)

	var (
		sig []byte
		err error
	)
	switch key := cred.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
		var digest []byte
		if scheme == ECDSAP256SHA256 {
			sum := sha256.Sum256(context)
			digest = sum[:]
		} else {
			sum := sha512.Sum384(context)
			digest = sum[:]
		}
		sig, err = ecdsa.SignASN1(rand.Reader, key, digest)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(key, context)
	case *rsa.PrivateKey:
		sum := sha256.Sum256(context)
		sig, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	default:
		return nil, errUnsupportedKey
	}
	if err != nil {
		return nil, err
	}

	var body []byte
	body = appendU16(body, scheme)
	body = appendU16(body, uint16(len(sig)))
	body = append(body, sig...)
	return handshakeHeader(TypeCertificateVfy, body), nil
}

var errUnsupportedKey = newTLSErr("unsupported private key type")

// signatureContext builds the TLS 1.3 signing string (RFC 8446 §4.4.3):
// 64 bytes of 0x20 (the ASCII space character), the context label, a single
// zero byte, and the transcript hash. The padding value is 0x20, NOT zero.
func signatureContext(label string, transcriptHash []byte) []byte {
	b := make([]byte, 64)
	for i := range b {
		b[i] = 0x20
	}
	b = append(b, label...)
	b = append(b, 0)
	b = append(b, transcriptHash...)
	return b
}

// buildFinished returns the Finished handshake message carrying verify_data.
func buildFinished(verifyData []byte) []byte {
	return handshakeHeader(TypeFinished, verifyData)
}
