// Package record implements a minimal TLS 1.3 record layer reader.
//
// The split-mode frontend only needs to understand records well enough to
// locate the first ClientHello; every subsequent byte is spliced to a
// backend untouched. The reader therefore focuses on safe, bounded
// reassembly and never touches record protection.
package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// TLS record content types (RFC 8446 §5.1).
const (
	ContentTypeChangeCipherSpec uint8 = 20
	ContentTypeHandshake        uint8 = 22
	ContentTypeApplicationData  uint8 = 23
)

const (
	// RecordHeaderLen is the 5-byte TLS record header.
	RecordHeaderLen = 5
	// MaxPlaintextRecord is the RFC 8446 per-record plaintext cap (16 KiB),
	// plus headroom for TLS 1.2-era CBC implementations (16+2048).
	MaxPlaintextRecord = 16384 + 2048
	// MaxHandshakeMessage bounds buffered handshake data while waiting for a
	// complete ClientHello. A legitimate ClientHello with ECH and padding
	// stays well under this; the bound stops a slow peer from pinning
	// unbounded frontend memory.
	MaxHandshakeMessage = 1 << 18 // 256 KiB
)

var (
	// ErrNotTLS means the first bytes do not begin a TLS handshake record.
	ErrNotTLS = errors.New("record: not a TLS handshake record")
	// ErrOversized means a reassembled message exceeded the safety bound.
	ErrOversized = errors.New("record: handshake message exceeded size limit")
)

// PeekedConn is a net.Conn whose first N bytes have already been buffered.
// Reads drain the buffer before touching the underlying connection, so the
// proxy can inspect a ClientHello and then splice the whole connection
// without the backend ever seeing a gap.
type PeekedConn struct {
	net.Conn
	buf *bytes.Buffer
}

// NewPeekedConn wraps c with an initial prefix already read from it.
func NewPeekedConn(c net.Conn, prefix []byte) *PeekedConn {
	return &PeekedConn{Conn: c, buf: bytes.NewBuffer(append([]byte(nil), prefix...))}
}

func (p *PeekedConn) Read(b []byte) (int, error) {
	if p.buf.Len() > 0 {
		return p.buf.Read(b)
	}
	return p.Conn.Read(b)
}

// Buffered reports how many inspect-but-not-consumed bytes remain.
func (p *PeekedConn) Buffered() int { return p.buf.Len() }

// recSpan marks one record's [start,end) byte range inside the buffer.
type recSpan struct{ start, end int }

// Reader pulls TLS records from a stream and reassembles the first handshake
// message. It is deliberately single-purpose: one ClientHello per connection.
type Reader struct {
	r   io.Reader
	buf []byte // contiguous TLS records read so far
}

// NewReader returns a record reader over r.
func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// fill reads at least one more chunk from the wire.
func (rd *Reader) fill() error {
	tmp := make([]byte, 4096)
	got, err := rd.r.Read(tmp)
	if got > 0 {
		rd.buf = append(rd.buf, tmp[:got]...)
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(rd.buf) > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	return nil
}

// FirstHandshakeMessage reads records until one complete handshake message
// has been reassembled and returns:
//
//   - msg: the full handshake message (type + 3-byte length + body)
//   - consumed: every raw record byte read up to the message boundary. The
//     backend expects the original record stream, so callers splice consumed
//     plus the live socket rather than re-encoding msg.
//
// It rejects anything whose first record is not a TLS handshake record, so
// plaintext-HTTP or garbage connections can be routed or closed cleanly.
func (rd *Reader) FirstHandshakeMessage() (msg, consumed []byte, err error) {
	// First record header establishes content type and the handshake length.
	for len(rd.buf) < RecordHeaderLen {
		if err := rd.fill(); err != nil {
			return nil, nil, err
		}
	}
	if rd.buf[0] != ContentTypeHandshake {
		return nil, nil, fmt.Errorf("%w: content type %d", ErrNotTLS, rd.buf[0])
	}

	// Parse records sequentially, tracking each record's [start,end) and the
	// running total of handshake payload bytes.
	var spans []recSpan
	payload := 0
	pos := 0
	declared := 0

	for {
		for pos+RecordHeaderLen > len(rd.buf) {
			if err := rd.fill(); err != nil {
				return nil, nil, err
			}
		}
		hdr := rd.buf[pos : pos+RecordHeaderLen]
		if hdr[0] != ContentTypeHandshake {
			return nil, nil, fmt.Errorf("record: unexpected content type %d while reassembling", hdr[0])
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen == 0 || recLen > MaxPlaintextRecord {
			return nil, nil, fmt.Errorf("record: implausible record length %d", recLen)
		}
		end := pos + RecordHeaderLen + recLen
		for end > len(rd.buf) {
			if err := rd.fill(); err != nil {
				return nil, nil, err
			}
		}
		spans = append(spans, recSpan{pos, end})
		payload += recLen

		// Once the first record's payload is present we can read the declared
		// handshake message length and know when to stop.
		if len(spans) == 1 {
			if recLen < 4 {
				return nil, nil, errors.New("record: handshake record too short")
			}
			bodyLen := int(rd.buf[pos+RecordHeaderLen+1])<<16 |
				int(rd.buf[pos+RecordHeaderLen+2])<<8 |
				int(rd.buf[pos+RecordHeaderLen+3])
			if bodyLen > MaxHandshakeMessage {
				return nil, nil, ErrOversized
			}
			declared = 4 + bodyLen
		}
		if payload >= declared {
			return rd.assemble(spans, declared)
		}
		pos = end
	}
}

// assemble concatenates record payloads, splits out the message, and retains
// any bytes beyond the boundary in the buffer (a pipelined second message).
func (rd *Reader) assemble(spans []recSpan, want int) (msg, consumed []byte, err error) {
	out := make([]byte, 0, want)
	for _, sp := range spans {
		out = append(out, rd.buf[sp.start+RecordHeaderLen:sp.end]...)
	}
	if len(out) < want {
		return nil, nil, io.ErrUnexpectedEOF
	}
	msg = append([]byte(nil), out[:want]...)
	consumedEnd := spans[len(spans)-1].end
	consumed = append([]byte(nil), rd.buf[:consumedEnd]...)
	rd.buf = rd.buf[consumedEnd:]
	return msg, consumed, nil
}
