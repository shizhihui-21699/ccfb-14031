package ech

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// Handshake message content types (RFC 8446 §4).
const (
	TypeClientHello       uint8 = 1
	TypeServerHello       uint8 = 2
	TypeEncryptedExt      uint8 = 8
	TypeCertificate       uint8 = 11
	TypeCertificateVerify uint8 = 15
	TypeFinished          uint8 = 20
	TypeMessageHash       uint8 = 254
)

// RawExtension is one parsed TLS extension, preserving its wire bytes.
type RawExtension struct {
	Type uint16
	Data []byte
}

// ClientHello is a minimally parsed TLS ClientHello. The parser keeps every
// field it needs for ECH decisions but retains the original bytes so the
// message can be re-serialized (or spliced) untouched.
type ClientHello struct {
	// Raw is the complete handshake message: 1-byte type + 3-byte length + body.
	Raw []byte
	// Body is Raw[4:].
	Body []byte

	LegacyVersion   uint16
	Random          []byte // 32 bytes
	SessionID       []byte
	CipherSuites    []byte // raw cipher suite list
	Compression     []byte // raw compression methods
	Extensions      []RawExtension
	ServerName      string // empty when absent
	SupportedVers   []uint16
	HasECH          bool
	IsInnerECH      bool // extension body is the single byte 0x01
	// InvalidECH marks a present but unparseable ECH extension (GREASE/spoof).
	InvalidECH   bool
	echParseErr  error
	ECH          *OuterECH
	hasPadding   bool
}

// OuterECH is a parsed outer encrypted_client_hello extension (RFC 9849 §5).
type OuterECH struct {
	KDFID       uint16
	AEADID      uint16
	ConfigID    uint8
	Enc         []byte // encapsulated HPKE key
	Payload     []byte // encrypted ClientHelloInner
	// ExtData is the full extension body bytes; Payload is a sub-slice of it.
	ExtData []byte
}

var (
	errMalformedClientHello = errors.New("ech: malformed ClientHello")
	errMalformedECHExt      = errors.New("ech: malformed encrypted_client_hello extension")
	errInvalidECHExt        = errors.New("ech: invalid encrypted_client_hello extension")
)

// ParseClientHello parses one TLS handshake message that must be a
// ClientHello. It accepts the full message including the 4-byte header.
func ParseClientHello(msg []byte) (*ClientHello, error) {
	if len(msg) < 4 || msg[0] != TypeClientHello {
		return nil, fmt.Errorf("%w: not a ClientHello", errMalformedClientHello)
	}
	bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if bodyLen != len(msg)-4 {
		return nil, fmt.Errorf("%w: declared length %d does not match %d bytes",
			errMalformedClientHello, bodyLen, len(msg)-4)
	}

	ch := &ClientHello{Raw: append([]byte(nil), msg...), Body: append([]byte(nil), msg[4:]...)}
	s := cryptobyte.String(ch.Body)

	if !s.ReadUint16(&ch.LegacyVersion) {
		return nil, errMalformedClientHello
	}
	if !s.ReadBytes(&ch.Random, 32) {
		return nil, errMalformedClientHello
	}
	if !readUint8LengthPrefixed(&s, &ch.SessionID) {
		return nil, errMalformedClientHello
	}
	if !readUint16LengthPrefixed(&s, &ch.CipherSuites) {
		return nil, errMalformedClientHello
	}
	if !readUint8LengthPrefixed(&s, &ch.Compression) {
		return nil, errMalformedClientHello
	}

	var extBlock cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&extBlock) || !s.Empty() {
		return nil, errMalformedClientHello
	}
	for !extBlock.Empty() {
		var extType uint16
		var data cryptobyte.String
		if !extBlock.ReadUint16(&extType) ||
			!extBlock.ReadUint16LengthPrefixed(&data) {
			return nil, errMalformedClientHello
		}
		// Clone: data points into the input, callers may outlive or mutate it.
		ch.Extensions = append(ch.Extensions, RawExtension{Type: extType, Data: bytes.Clone(data)})
	}

	for i := range ch.Extensions {
		ext := &ch.Extensions[i]
		switch ext.Type {
		case ExtensionServerName:
			ch.ServerName = parseServerName(ext.Data)
		case ExtensionSupportedVersions:
			ch.SupportedVers = parseSupportedVersions(ext.Data)
		case ExtensionPadding:
			ch.hasPadding = true
		case ExtensionECH:
			ch.HasECH = true
			if len(ext.Data) == 1 && ext.Data[0] == InnerECHExtByte {
				ch.IsInnerECH = true
				continue
			}
			outer, err := parseOuterECH(ext.Data)
			if err != nil {
				// A GREASE/spoofed ECH body (unknown leading byte or truncated
				// payload) is common. Keep the hello parseable and flag it so
				// Handle can classify the connection as a reject rather than
				// failing the whole ClientHello parse.
				ch.InvalidECH = true
				ch.echParseErr = err
				continue
			}
			ch.ECH = outer
		}
	}
	return ch, nil
}

// parseOuterECH parses the outer ClientHello ECH extension body:
//
//	outer ECH {
//	  uint8  outer=0;
//	  HpkeCipherSuite cipher_suite;  // uint16 kdf_id, uint16 aead_id
//	  uint8  config_id;
//	  opaque enc<0..255>;
//	  opaque encrypted_ch<0..2^16-1>;
//	}
func parseOuterECH(data []byte) (*OuterECH, error) {
	s := cryptobyte.String(append([]byte(nil), data...))
	var tag uint8
	if !s.ReadUint8(&tag) {
		return nil, errMalformedECHExt
	}
	if tag == InnerECHExtByte {
		return nil, errInvalidECHExt
	}
	if tag != OuterECHExtByte {
		return nil, errInvalidECHExt
	}
	o := &OuterECH{ExtData: append([]byte(nil), data...)}
	if !s.ReadUint16(&o.KDFID) ||
		!s.ReadUint16(&o.AEADID) ||
		!s.ReadUint8(&o.ConfigID) ||
		!readUint16LengthPrefixed(&s, &o.Enc) ||
		!readUint16LengthPrefixed(&s, &o.Payload) ||
		!s.Empty() {
		return nil, errMalformedECHExt
	}
	return o, nil
}

func parseServerName(data []byte) string {
	s := cryptobyte.String(data)
	var list cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&list) {
		return ""
	}
	for !list.Empty() {
		var nameType uint8
		var name cryptobyte.String
		if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&name) {
			return ""
		}
		if nameType == 0 { // host_name
			return string(name)
		}
	}
	return ""
}

func parseSupportedVersions(data []byte) []uint16 {
	s := cryptobyte.String(data)
	var versions cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&versions) {
		return nil
	}
	var out []uint16
	for !versions.Empty() {
		var v uint16
		if !versions.ReadUint16(&v) {
			return nil
		}
		out = append(out, v)
	}
	return out
}

// OffersTLS13 reports whether the ClientHello negotiable at TLS 1.3, ignoring
// GREASE version values.
func (ch *ClientHello) OffersTLS13() bool {
	for _, v := range ch.SupportedVers {
		if isGREASEUint16(v) {
			continue
		}
		if v == 0x0304 { // TLS 1.3
			return true
		}
	}
	return false
}

// isGREASEUint16 matches the GREASE reservation pattern (RFC 8701): the two
// bytes are equal and each is of the form 0x?a where ? is one hex nibble.
func isGREASEUint16(v uint16) bool {
	return byte(v) == byte(v>>8) && v&0x0f0f == 0x0a0a
}

// OuterAAD builds ClientHelloOuterAAD (RFC 9849 §5.2): the wire ClientHello
// with the ECH extension's encrypted_ch field replaced by zeros of identical
// length. Everything else, including the 4-byte header, is untouched.
//
// The replacement is done on the body and the header reattached, so any
// length fields stay valid — only extension contents change, never sizes.
func (ch *ClientHello) OuterAAD() ([]byte, error) {
	if ch.ECH == nil {
		return nil, errors.New("ech: ClientHello carries no outer ECH extension")
	}
	// Locate the encrypted_ch bytes inside the raw message and zero them. The
	// payload sub-slice position is found by searching for its exact byte
	// pattern bounds within the extension data; instead we recompute offsets
	// from the wire to stay independent of backing-array aliasing.
	body := bytes.Clone(ch.Body)

	extDataOff, payloadOff, payloadLen, err := ch.locateECHPayload(body)
	if err != nil {
		return nil, err
	}
	_ = extDataOff
	for i := payloadOff; i < payloadOff+payloadLen; i++ {		body[i] = 0
	}

	out := make([]byte, 0, 4+len(body))
	out = append(out, ch.Raw[:4]...)
	out = append(out, body...)
	return out, nil
}

// locateECHPayload walks the outer ClientHello's extension block and returns
// body-relative offsets of the ECH extension data block and its
// encrypted_ch field (plus length). It re-parses in wire order rather than
// guessing from trailing bytes, because the ECH extension body has leading
// fields (tag, ciphersuite, config id, enc) before the payload length prefix.
func (ch *ClientHello) locateECHPayload(body []byte) (extDataOffset, payloadOffset, payloadLen int, err error) {
	s := cryptobyte.String(body)
	if !s.Skip(2 + 32) || // version + random
		!skipUint8LengthPrefixed(&s) || // session id
		!skipUint16LengthPrefixed(&s) || // cipher suites
		!skipUint8LengthPrefixed(&s) { // compression
		return 0, 0, 0, errMalformedClientHello
	}
	var extBlock cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&extBlock) {
		return 0, 0, 0, errMalformedClientHello
	}
	cursor := len(body) - len(extBlock)
	for !extBlock.Empty() {
		var extType uint16
		var data cryptobyte.String
		if !extBlock.ReadUint16(&extType) || !extBlock.ReadUint16LengthPrefixed(&data) {
			return 0, 0, 0, errMalformedClientHello
		}
		dataOff := cursor + 4
		cursor = dataOff + len(data)
		if extType != ExtensionECH {
			continue
		}
		// Outer ECH extension body layout (RFC 9849 §5):
		// u8 tag | u16 kdf_id | u16 aead_id | u8 config_id |
		// u16 enc<..> | u16 encrypted_ch<..>
		inner := cryptobyte.String(data)
		var tag uint8
		var enc cryptobyte.String
		if !inner.ReadUint8(&tag) ||
			!inner.Skip(4) || // kdf_id + aead_id
			!inner.Skip(1) || // config_id
			!inner.ReadUint16LengthPrefixed(&enc) {
			return 0, 0, 0, errMalformedECHExt
		}
		var payload cryptobyte.String
		if !inner.ReadUint16LengthPrefixed(&payload) {
			return 0, 0, 0, errMalformedECHExt
		}
		// After ReadUint16LengthPrefixed, len(data)-len(inner) points at the
		// END of the payload value (the next unparsed byte). The value start
		// is therefore end minus its length.
		payloadEnd := dataOff + len(data) - len(inner)
		payloadStart := payloadEnd - len(payload)
		return dataOff, payloadStart, len(payload), nil
	}
	return 0, 0, 0, errors.New("ech: ECH extension not found while building AAD")
}
