package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

type slowReader struct{ data []byte }

func (s *slowReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	p[0] = s.data[0]
	s.data = s.data[1:]
	return 1, nil
}

// makeHandshakeRecords builds TLS records wrapping one handshake message,
// optionally split across multiple records at a given payload size.
func makeHandshakeRecords(msg []byte, splitAt int) []byte {
	var out []byte
	pos := 0
	if splitAt <= 0 || splitAt >= len(msg) {
		splitAt = len(msg)
	}
	for pos < len(msg) {
		end := pos + splitAt
		if end > len(msg) {
			end = len(msg)
		}
		payload := msg[pos:end]
		hdr := []byte{ContentTypeHandshake, 0x03, 0x01,
			byte(len(payload) >> 8), byte(len(payload))}
		out = append(out, hdr...)
		out = append(out, payload...)
		pos = end
	}
	return out
}

func makeClientHello(bodyLen int) []byte {
	body := make([]byte, bodyLen)
	msg := make([]byte, 4+bodyLen)
	msg[0] = 22
	binary.BigEndian.PutUint32(msg[0:4], uint32(1)<<24|uint32(bodyLen))
	// type=1 is encoded in top byte; fix header properly
	msg[0] = 1 // handshake type ClientHello
	msg[1] = byte(bodyLen >> 16)
	msg[2] = byte(bodyLen >> 8)
	msg[3] = byte(bodyLen)
	copy(msg[4:], body)
	return msg
}

func TestSingleRecord(t *testing.T) {
	msg := makeClientHello(200)
	stream := makeHandshakeRecords(msg, 0)
	rd := NewReader(bytes.NewReader(stream))
	got, consumed, err := rd.FirstHandshakeMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("reassembled message mismatch")
	}
	if !bytes.Equal(consumed, stream) {
		t.Fatal("consumed bytes mismatch")
	}
}

func TestFragmentedRecords(t *testing.T) {
	msg := makeClientHello(500)
	// Split across records of 100 bytes each.
	stream := makeHandshakeRecords(msg, 100)
	rd := NewReader(bytes.NewReader(stream))
	got, consumed, err := rd.FirstHandshakeMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("fragmented reassembly mismatch")
	}
	if !bytes.Equal(consumed, stream) {
		t.Fatal("consumed mismatch on fragmentation")
	}
}

func TestByteByByte(t *testing.T) {
	msg := makeClientHello(300)
	stream := makeHandshakeRecords(msg, 50)
	// Feed one byte at a time to exercise the fill loop.
	rd := NewReader(&slowReader{data: stream})
	got, _, err := rd.FirstHandshakeMessage()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("slow reader reassembly mismatch")
	}
}

func TestNonTLS(t *testing.T) {
	rd := NewReader(bytes.NewReader([]byte("GET / HTTP/1.1\r\n")))
	if _, _, err := rd.FirstHandshakeMessage(); !errors.Is(err, ErrNotTLS) {
		t.Fatalf("want ErrNotTLS, got %v", err)
	}
}

func TestTruncated(t *testing.T) {
	msg := makeClientHello(100)
	stream := makeHandshakeRecords(msg, 0)
	rd := NewReader(bytes.NewReader(stream[:len(stream)-10]))
	if _, _, err := rd.FirstHandshakeMessage(); err == nil {
		t.Fatal("expected error on truncated record")
	}
}

func TestOversizedHandshake(t *testing.T) {
	// Declare a body larger than the safety bound.
	huge := MaxHandshakeMessage + 1
	msg := []byte{1, byte(huge >> 16), byte(huge >> 8), byte(huge)}
	body := make([]byte, 4)
	msg = append(msg, body...)
	// Pad so the record header is readable.
	stream := makeHandshakeRecords(append(msg, make([]byte, 10)...), 0)
	rd := NewReader(bytes.NewReader(stream))
	if _, _, err := rd.FirstHandshakeMessage(); !errors.Is(err, ErrOversized) {
		t.Fatalf("want ErrOversized, got %v", err)
	}
}

func TestPeekedConn(t *testing.T) {
	client, server := netPipe(t)
	go func() { _, _ = server.Write([]byte("prefixrest")); server.Close() }()
	pc := NewPeekedConn(client, []byte("prefix"))
	all, err := io.ReadAll(pc)
	if err != nil {
		t.Fatal(err)
	}
	if string(all) != "prefixprefixrest" {
		t.Fatalf("PeekedConn read = %q", all)
	}
}

func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}
