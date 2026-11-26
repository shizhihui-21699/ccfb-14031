package tls13

import (
	"crypto"
	"encoding/binary"
	"errors"
)

// Handshake message types (RFC 8446 §4).
const (
	HelloRetryRequest   uint8 = 2 // shares ServerHello number
	TypeServerHello     uint8 = 2
	TypeEncryptedExt    uint8 = 8
	TypeCertificate     uint8 = 11
	TypeCertificateReq  uint8 = 13
	TypeCertificateVfy  uint8 = 15
	TypeFinished        uint8 = 20
	TypeMessageHash     uint8 = 254
)

// Extension numbers used by the engine.
const (
	ExtServerName        uint16 = 0x0000
	ExtSupportedVersions uint16 = 0x002b
	ExtKeyShare          uint16 = 0x0033
	ExtSupportedGroups   uint16 = 0x000a
	ExtSigAlgorithms     uint16 = 0x000d
	ExtALPN              uint16 = 0x0010
	ExtECH               uint16 = 0xfe0d
	ExtECHOuterExts      uint16 = 0xfd00
	ExtPadding           uint16 = 0x0015
)

// transcript is a running hash of *handshake messages* (record headers
// excluded), exactly as TLS 1.3 key derivation requires.
type transcript struct {
	h crypto.Hash
}

func newTranscript(h crypto.Hash) *transcript { return &transcript{h: h} }

// hashMsg returns Hash(handshake message), including the 4-byte header.
func (t *transcript) hashMsg(handshakeMsg []byte) []byte {
	hh := t.h.New()
	hh.Write(handshakeMsg)
	return hh.Sum(nil)
}

// handshakeHeader prefixes a body with its type and 3-byte length.
func handshakeHeader(typ uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = typ
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

// u16 helpers.
func putU16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }

var errParse = errors.New("tls13: malformed handshake message")

// extensionView is one parsed extension from a ClientHello.
type extensionView struct {
	typ  uint16
	data []byte
}

// parseExtensions walks a u16-length-prefixed extension block.
func parseExtensions(block []byte) ([]extensionView, error) {
	if len(block) < 2 {
		return nil, errParse
	}
	total := int(binary.BigEndian.Uint16(block))
	block = block[2:]
	if total != len(block) {
		return nil, errParse
	}
	var out []extensionView
	for len(block) > 0 {
		if len(block) < 4 {
			return nil, errParse
		}
		typ := binary.BigEndian.Uint16(block)
		dlen := int(binary.BigEndian.Uint16(block[2:]))
		block = block[4:]
		if dlen > len(block) {
			return nil, errParse
		}
		out = append(out, extensionView{typ: typ, data: append([]byte(nil), block[:dlen]...)})
		block = block[dlen:]
	}
	return out, nil
}

// findExt returns the first extension of a given type, or nil.
func findExt(exts []extensionView, typ uint16) []byte {
	for _, e := range exts {
		if e.typ == typ {
			return e.data
		}
	}
	return nil
}
