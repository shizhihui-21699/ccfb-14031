package tls13

import "io"

// ReadOneRecordExported exposes record reading for external interop harnesses
// and the standalone demo server.
func ReadOneRecordExported(r io.Reader) ([]byte, error) {
	return readOneRecord(r)
}

// RunExported runs a server handshake from a first TLS record captured by
// ReadOneRecordExported. The record's five-byte header is stripped to obtain
// the handshake message.
func (s *Server) RunExported(firstRecord []byte) (*HandshakeResult, error) {
	return s.Run(firstRecord[5:], firstRecord)
}
