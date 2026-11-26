package ech

import "golang.org/x/crypto/cryptobyte"

// Small cryptobyte wrappers used throughout the wire parser. These mirror the
// unexported helpers in crypto/tls.

func readUint8LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	var v cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&v) {
		return false
	}
	*out = v
	return true
}

func readUint16LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	var v cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&v) {
		return false
	}
	*out = v
	return true
}

func skipUint8LengthPrefixed(s *cryptobyte.String) bool {
	var v cryptobyte.String
	return s.ReadUint8LengthPrefixed(&v)
}

func skipUint16LengthPrefixed(s *cryptobyte.String) bool {
	var v cryptobyte.String
	return s.ReadUint16LengthPrefixed(&v)
}
