package tls13

import (
	"encoding/binary"
	"errors"
)

// ClientHelloInfo is the subset of a (possibly decrypted inner) ClientHello
// the server engine needs.
type ClientHelloInfo struct {
	Raw           []byte // full handshake message (type+len+body)
	Random        []byte
	SessionID     []byte
	CipherSuites  []uint16
	Extensions    []extensionView
	ServerName    string
	ALPN          []string
	KeyShareX25519 []byte // raw client X25519 key share, nil if absent
}

// ParseClientHello fully parses a TLS 1.3-capable ClientHello handshake
// message. It tolerates GREASE values and unknown extensions.
func ParseClientHello(msg []byte) (*ClientHelloInfo, error) {
	if len(msg) < 4 || msg[0] != 1 {
		return nil, errors.New("tls13: not a ClientHello")
	}
	declared := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if declared != len(msg)-4 {
		return nil, errParse
	}
	p := msg[4:]
	if len(p) < 2+32+1 {
		return nil, errParse
	}
	info := &ClientHelloInfo{Raw: append([]byte(nil), msg...)}
	pos := 0
	pos += 2 // legacy_version
	info.Random = append([]byte(nil), p[pos:pos+32]...)
	pos += 32
	sidLen := int(p[pos])
	pos++
	if pos+sidLen > len(p) {
		return nil, errParse
	}
	info.SessionID = append([]byte(nil), p[pos:pos+sidLen]...)
	pos += sidLen

	if pos+2 > len(p) {
		return nil, errParse
	}
	csLen := int(binary.BigEndian.Uint16(p[pos:]))
	pos += 2
	if pos+csLen > len(p) || csLen%2 != 0 {
		return nil, errParse
	}
	for i := 0; i < csLen; i += 2 {
		info.CipherSuites = append(info.CipherSuites, binary.BigEndian.Uint16(p[pos+i:]))
	}
	pos += csLen

	if pos+1 > len(p) {
		return nil, errParse
	}
	cmLen := int(p[pos])
	pos++
	if pos+cmLen > len(p) {
		return nil, errParse
	}
	pos += cmLen

	if pos+2 > len(p) {
		return nil, errParse
	}
	extTotal := int(binary.BigEndian.Uint16(p[pos:]))
	pos += 2
	if pos+extTotal != len(p) {
		return nil, errParse
	}
	exts, err := parseExtensions(p[pos-2:])
	if err != nil {
		return nil, err
	}
	info.Extensions = exts

	if sn := findExt(exts, ExtServerName); sn != nil {
		info.ServerName = parseSNI(sn)
	}
	if alpn := findExt(exts, ExtALPN); alpn != nil {
		info.ALPN = parseALPN(alpn)
	}
	if ks := findExt(exts, ExtKeyShare); ks != nil {
		info.KeyShareX25519 = parseX25519Share(ks)
	}
	return info, nil
}

// NegotiateSuite picks the first server-preferred suite the client offered.
func NegotiateSuite(offered []uint16) (*Suite, error) {
	offeredSet := make(map[uint16]bool, len(offered))
	for _, id := range offered {
		offeredSet[id] = true
	}
	for _, id := range PreferenceOrder {
		if offeredSet[id] {
			return SuitesByID[id], nil
		}
	}
	return nil, errors.New("tls13: no common cipher suite")
}

func parseSNI(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data))
	if listLen+2 != len(data) {
		return ""
	}
	p := data[2:]
	if len(p) < 3 {
		return ""
	}
	if p[0] != 0 { // host_name type
		return ""
	}
	nameLen := int(binary.BigEndian.Uint16(p[1:]))
	p = p[3:]
	if nameLen > len(p) {
		return ""
	}
	return string(p[:nameLen])
}

func parseALPN(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	total := int(binary.BigEndian.Uint16(data))
	if total+2 != len(data) {
		return nil
	}
	p := data[2:]
	var out []string
	for len(p) > 0 {
		if len(p) < 1 {
			return nil
		}
		l := int(p[0])
		p = p[1:]
		if l > len(p) {
			return nil
		}
		out = append(out, string(p[:l]))
		p = p[l:]
	}
	return out
}

// parseX25519Share extracts the X25519 key_exchange entry. It ignores other
// groups and GREASE entries; the engine negotiates X25519 only.
func parseX25519Share(data []byte) []byte {
	if len(data) < 2 {
		return nil
	}
	total := int(binary.BigEndian.Uint16(data))
	if total+2 != len(data) {
		return nil
	}
	p := data[2:]
	for len(p) >= 4 {
		group := binary.BigEndian.Uint16(p)
		klen := int(binary.BigEndian.Uint16(p[2:]))
		p = p[4:]
		if klen > len(p) {
			return nil
		}
		if group == X25519 && klen == 32 {
			return append([]byte(nil), p[:klen]...)
		}
		p = p[klen:]
	}
	return nil
}
