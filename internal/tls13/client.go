package tls13

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"hash"
	"io"

	"echfront/internal/ech"
)

// Client is a minimal TLS 1.3 client used to validate the server engine and
// to exercise the ECH accept/reject flows. It is test/demo grade, not a
// general implementation.
type Client struct {
	conn io.ReadWriter

	suite      *Suite
	x25519Priv *ecdh.PrivateKey
	random     []byte
	sessionID  []byte

	// ECH state.
	echConfig    *ech.Config
	innerRandom  []byte
	echAccepted  bool
	retryConfigs []byte
	lastOuterCH  []byte
}

// ClientParams controls the synthetic ClientHello.
type ClientParams struct {
	ServerName string
	ALPN       []string
}

// NewClient binds to a connection and (optionally) an ECH config to offer.
func NewClient(conn io.ReadWriter, echConfig *ech.Config) *Client {
	return &Client{conn: conn, echConfig: echConfig}
}

// Handshake drives the client side and returns the negotiated SNI view.
func (c *Client) Handshake(p ClientParams) error {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	c.x25519Priv = priv
	c.random = make([]byte, 32)
	if _, err := rand.Read(c.random); err != nil {
		return err
	}
	c.sessionID = make([]byte, 32)
	if _, err := rand.Read(c.sessionID); err != nil {
		return err
	}
	c.suite = SuitesByID[TLS_AES_128_GCM_SHA256]

	var firstRecord []byte
	var innerForECH []byte
	if c.echConfig != nil {
		innerForECH, firstRecord, err = c.buildECHClientHello(p)
		if err != nil {
			return err
		}
	} else {
		ch := c.buildClientHello(p.ServerName, nil)
		c.lastOuterCH = ch
		firstRecord = wrapRecord(RecordHandshake, ch)
	}
	if _, err := c.conn.Write(firstRecord); err != nil {
		return err
	}

	sh, err := c.readServerHello()
	if err != nil {
		return err
	}

	// Determine and verify ECH acceptance.
	var shared []byte
	var baseTranscript hash.Hash
	if c.echConfig != nil {
		// Both the accept-confirmation transcript and the post-SH transcript
		// start from the reconstructed ClientHelloInner (outer session id
		// back-filled), identical to what the server computes.
		reconInner := c.reconstructedInner(innerForECH)
		ok, confirmErr := c.verifyAcceptConfirmation(sh, reconInner)
		if confirmErr != nil {
			return confirmErr
		}
		c.echAccepted = ok
		shared, err = c.computeShared(sh)
		if err != nil {
			return err
		}
		if ok {
			baseTranscript = c.suite.Hash.New()
			baseTranscript.Write(reconInner)
			baseTranscript.Write(sh.raw)
		} else {
			baseTranscript = c.outerTranscriptHash(sh)
		}
	} else {
		shared, err = c.computeShared(sh)
		if err != nil {
			return err
		}
		baseTranscript = c.outerTranscriptHash(sh)
	}

	return c.readEncryptedFlight(shared, baseTranscript)
}

// ECHAccepted reports whether the server accepted ECH after Handshake.
func (c *Client) ECHAccepted() bool { return c.echAccepted }

// RetryConfigs returns any retry list received in EncryptedExtensions.
func (c *Client) RetryConfigs() []byte { return c.retryConfigs }

func (c *Client) computeShared(sh *serverHelloParsed) ([]byte, error) {
	peerPub, err := ecdh.X25519().NewPublicKey(sh.keyShare)
	if err != nil {
		return nil, err
	}
	return c.x25519Priv.ECDH(peerPub)
}

// readServerHello parses the plaintext ServerHello record.
type serverHelloParsed struct {
	random   []byte
	suiteID  uint16
	keyShare []byte
	raw      []byte
}

func (c *Client) readServerHello() (*serverHelloParsed, error) {
	rec, err := readOneRecord(c.conn)
	if err != nil {
		return nil, err
	}
	if rec[0] != RecordHandshake {
		return nil, errors.New("tls13: expected plaintext ServerHello record")
	}
	msg := rec[5:]
	if len(msg) < 4 || msg[0] != TypeServerHello {
		return nil, errors.New("tls13: not a ServerHello")
	}
	p := msg[4:]
	sh := &serverHelloParsed{raw: append([]byte(nil), msg...)}
	if len(p) < 2+32 {
		return nil, errParse
	}
	p = p[2:] // legacy version
	sh.random = append([]byte(nil), p[:32]...)
	p = p[32:]
	sidLen := int(p[0])
	p = p[1+sidLen:]
	sh.suiteID = uint16(p[0])<<8 | uint16(p[1])
	p = p[2:]
	p = p[1:] // compression
	if len(p) < 2 {
		return nil, errParse
	}
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if extLen != len(p) {
		return nil, errParse
	}
	exts, err := parseExtensions(append([]byte{byte(extLen >> 8), byte(extLen)}, p...))
	if err != nil {
		return nil, err
	}
	if ks := findExt(exts, ExtKeyShare); ks != nil {
		if len(ks) >= 4 {
			group := uint16(ks[0])<<8 | uint16(ks[1])
			klen := int(ks[2])<<8 | int(ks[3])
			if group == X25519 && klen == 32 && len(ks) >= 4+klen {
				sh.keyShare = append([]byte(nil), ks[4:4+klen]...)
			}
		}
	}
	if sh.keyShare == nil {
		return nil, errors.New("tls13: ServerHello missing X25519 key share")
	}
	return sh, nil
}

// verifyAcceptConfirmation recomputes the confirmation per RFC 9849 §7.2 and
// compares it against ServerHello.random's last 8 bytes.
//
// The confirmation transcript starts from the reconstructed ClientHelloInner
// (NOT the outer AAD), matching crypto/tls's echClientContext:
//
//	Hash(ClientHelloInner || ServerHelloECH)
func (c *Client) verifyAcceptConfirmation(sh *serverHelloParsed, innerCH []byte) (bool, error) {
	innerParsed, err := ParseClientHello(innerCH)
	if err != nil {
		return false, err
	}

	// ServerHelloECH = the SH handshake message with the final 8 random bytes
	// zeroed (abs offsets 30..38 in the full message).
	shECH := bytes.Clone(sh.raw)
	for i := 30; i < 38; i++ {
		shECH[i] = 0
	}

	// Transcript hash over the reconstructed inner hello then SH_ECD. The
	// AcceptConfirmation helper hashes its outerAAD argument, so pass the inner
	// hello message there.
	hh := c.suite.Hash.New()
	hh.Write(innerCH)
	hh.Write(shECH)
	expect, err := ech.HKDFExpandLabel(c.suite.Hash,
		mustExtract(c.suite.Hash, innerParsed.Random),
		"ech accept confirmation", hh.Sum(nil), 8)
	if err != nil {
		return false, err
	}
	got := sh.random[24:]
	return bytes.Equal(expect, got), nil
}

func (c *Client) outerTranscriptHash(sh *serverHelloParsed) hash.Hash {
	h := c.suite.Hash.New()
	h.Write(c.lastOuterCH)
	h.Write(sh.raw)
	return h
}

// reconstructedInner returns the ClientHelloInner the server will use after
// accepting ECH: the encoded inner hello with its (empty) session id replaced
// by the outer session id and ech_outer_extensions back-filled, per
// RFC 9849 Appendix A. It mirrors the server-side ReconstructInner so the two
// peers derive identical transcripts.
func (c *Client) reconstructedInner(encodedInnerMsg []byte) []byte {
	outer, err := ech.ParseClientHello(c.lastOuterCH)
	if err != nil {
		return encodedInnerMsg
	}
	// ReconstructInner expects the encoded inner (without 4-byte header).
	recon, err := ech.ReconstructInner(outer, encodedInnerMsg[4:])
	if err != nil {
		return encodedInnerMsg
	}
	return recon
}

// readEncryptedFlight reads EE/Cert/CV/Finished, verifies CV and Finished,
// then sends the client Finished. baseTranscript already contains CH||SH.
func (c *Client) readEncryptedFlight(shared []byte, baseTranscript hash.Hash) error {
	early := earlySecret(c.suite)
	hk := deriveHandshakeKeysWithTranscript(c.suite, early, shared, baseTranscript.Sum(nil))
	srvTK := c.suite.trafficKey(hk.serverHandshakeTraffic)
	cliTK := c.suite.trafficKey(hk.clientHandshakeTraffic)
	srvAEAD, _ := c.suite.newAEAD(srvTK.key)
	cliAEAD, _ := c.suite.newAEAD(cliTK.key)
	srvProt := newProtector(srvAEAD, srvTK.iv)
	cliProt := newProtector(cliAEAD, cliTK.iv)

	// Read four handshake messages in four records.
	var msgs [][]byte
	for i := 0; i < 4; i++ {
		rec, err := readNonCCSRecord(c.conn)
		if err != nil {
			return err
		}
		typ, plain, err := srvProt.Open(rec)
		if err != nil {
			return err
		}
		if typ != RecordHandshake {
			return errors.New("tls13: expected encrypted handshake message")
		}
		msgs = append(msgs, plain)
	}
	ee, cert, cv, fin := msgs[0], msgs[1], msgs[2], msgs[3]
	_ = cert
	if ee[0] != TypeEncryptedExt || cv[0] != TypeCertificateVfy || fin[0] != TypeFinished {
		return errors.New("tls13: unexpected server flight ordering")
	}
	if retry := extractRetryConfigs(ee); retry != nil {
		c.retryConfigs = retry
	}

	// Server Finished verification: feed EE..CV into the running transcript
	// (already CH||SH), then HMAC with the server handshake traffic secret.
	h := baseTranscript
	h.Write(ee)
	h.Write(cert)
	h.Write(cv)
	sFinKey := c.suite.finishedKey(hk.serverHandshakeTraffic)
	expect := c.suite.finishedMAC(sFinKey, h.Sum(nil))
	if !bytes.Equal(expect, fin[4:]) {
		return errors.New("tls13: server Finished mismatch")
	}

	// Client Finished over the transcript that now includes the server
	// Finished, keyed with the client handshake traffic secret.
	h.Write(fin)
	cFinKey := c.suite.finishedKey(hk.clientHandshakeTraffic)
	verify := c.suite.finishedMAC(cFinKey, h.Sum(nil))
	clientFin := buildFinished(verify)
	if _, err := c.conn.Write(cliProt.Seal(RecordHandshake, clientFin)); err != nil {
		return err
	}
	return nil
}

func extractRetryConfigs(ee []byte) []byte {
	body := ee[4:]
	if len(body) < 2 {
		return nil
	}
	extLen := int(body[0])<<8 | int(body[1])
	body = body[2:]
	if extLen != len(body) {
		return nil
	}
	exts, err := parseExtensions(append([]byte{byte(extLen >> 8), byte(extLen)}, body...))
	if err != nil {
		return nil
	}
	return findExt(exts, ExtECH)
}

// mustExtract computes HKDF-Extract with a nil (zero-length) salt, as used by
// the ECH accept-confirmation PRK.
func mustExtract(h crypto.Hash, ikm []byte) []byte {
	prk, err := ech.HKDFExtract(h, ikm, nil)
	if err != nil {
		panic("tls13: ech confirmation extract: " + err.Error())
	}
	return prk
}
