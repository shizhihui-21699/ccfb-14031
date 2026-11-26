package tls13

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
)

// Record content types.
const (
	RecordHandshake       uint8 = 22
	RecordApplicationData uint8 = 23
	RecordAlert           uint8 = 21
	RecordChangeCipherSpec uint8 = 20
)

// DummyChangeCipherSpec is the TLS 1.3 compatibility record sent after the
// ServerHello (RFC 8446 §5.1): a change_cipher_spec record whose single byte
// is 1. It carries no keying meaning but is mandatory for middlebox tolerance.
func DummyChangeCipherSpec() []byte {
	return []byte{RecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}
}

// recordVersion is the legacy version echoed in every TLS 1.3 record.
const recordVersion uint16 = 0x0303

// protector seals/opens TLS 1.3 records with one directional traffic key.
// The nonce is XOR(iv, padded record sequence number) (RFC 8446 §5.3).
type protector struct {
	aead  cipher.AEAD
	iv    []byte
	seq   uint64
	inner bool // true once the handshake has switched to inner plaintext
}

func newProtector(aead cipher.AEAD, iv []byte) *protector {
	return &protector{aead: aead, iv: append([]byte(nil), iv...)}
}

func (p *protector) nonce() []byte {
	n := append([]byte(nil), p.iv...)
	// Sequence number is right-aligned into the nonce length.
	binary.BigEndian.PutUint64(n[len(n)-8:], binary.BigEndian.Uint64(n[len(n)-8:])^p.seq)
	p.seq++
	return n
}

// Seal produces one TLS 1.3 application-data record carrying an (optionally
// inner-typed) handshake or application payload.
func (p *protector) Seal(recordType uint8, payload []byte) []byte {
	// TLS 1.3 appends the actual content type as the final inner byte.
	inner := make([]byte, 0, len(payload)+1)
	inner = append(inner, payload...)
	inner = append(inner, recordType)

	overhead := p.aead.Overhead()
	recLen := len(inner) + overhead
	header := []byte{RecordApplicationData, 0x03, 0x03,
		byte(recLen >> 8), byte(recLen)}
	ciphertext := p.aead.Seal(nil, p.nonce(), inner, header)

	out := make([]byte, 0, len(header)+len(ciphertext))
	out = append(out, header...)
	out = append(out, ciphertext...)
	return out
}

// Open decrypts one TLS 1.3 record and returns its inner content type and
// plaintext. It handles only single-record inputs, which is all the engine
// produces and consumes during the handshake.
func (p *protector) Open(record []byte) (contentType uint8, plaintext []byte, err error) {
	if len(record) < 5+1 {
		return 0, nil, errors.New("tls13: record too short")
	}
	header := record[:5]
	if header[0] != RecordApplicationData {
		return 0, nil, errors.New("tls13: expected encrypted application-data record")
	}
	declared := int(binary.BigEndian.Uint16(header[3:5]))
	if declared != len(record)-5 {
		return 0, nil, errors.New("tls13: record length mismatch")
	}
	pt, err := p.aead.Open(nil, p.nonce(), record[5:], header)
	if err != nil {
		return 0, nil, err
	}
	if len(pt) == 0 {
		return 0, nil, errors.New("tls13: empty inner plaintext")
	}
	return pt[len(pt)-1], pt[:len(pt)-1], nil
}
