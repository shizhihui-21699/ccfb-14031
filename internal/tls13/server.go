package tls13

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"errors"
	"hash"
	"io"
	"os"

	"echfront/internal/ech"
)

// sendDummyCCS controls emission of the post-ServerHello change_cipher_spec
// record. RFC 8446 mandates it for middlebox compatibility; the flag exists so
// interop tests can toggle it. It can be overridden with ECH_NO_CCS=1.
var sendDummyCCS = os.Getenv("ECH_NO_CCS") == ""


// ServerConfig configures the minimal TLS 1.3 server engine.
type ServerConfig struct {
	// Credential is the signing certificate offered for every handshake.
	Credential *Credential
	// ECHDecrypter, when set, enables ECH acceptance and retry.
	ECHDecrypter *ech.Decrypter
	// RetryConfigs is the wire ECHConfigList sent on reject. May be nil.
	RetryConfigs []byte
	// AcceptedCredential overrides Credential once ECH is accepted (the real
	// origin cert); when nil the same credential is used.
	AcceptedCredential *Credential
}

// Server drives one TLS 1.3 connection from a parsed first ClientHello.
type Server struct {
	cfg   ServerConfig
	suite *Suite

	conn io.ReadWriter

	innerCH  *ClientHelloInfo // decrypted inner hello (accept only)
	outerCH  *ClientHelloInfo // wire outer hello
	echState *ech.Result

	serverX25519 *ecdh.PrivateKey
	shared       []byte
	lastServerHello []byte

	// Two transcripts are maintained during an ECH-accepted handshake:
	//   outerTranscript – hash over ClientHelloOuterAAD (used for the accept
	//                     confirmation and outer-derived handshake keys)
	//   innerTranscript – the RFC 8446 transcript reset to ClientHelloInner,
	//                     used for everything after ServerHello
	outerTranscript hash.Hash
	innerTranscript hash.Hash
}

// NewServer binds a config to a connection.
func NewServer(cfg ServerConfig, conn io.ReadWriter) *Server {
	return &Server{cfg: cfg, conn: conn}
}

// HandshakeResult reports what happened, useful for proxy logging/routing.
type HandshakeResult struct {
	ECHAccepted bool
	InnerSNI    string
	OuterSNI    string
	SuiteID     uint16
}

// Run performs the server-side handshake. The first ClientHello bytes are
// passed in (the proxy has already consumed them from the record stream).
// plaintextFirstRecord is the complete outer TLS record including its 5-byte
// header; firstMessage is its handshake message.
func (s *Server) Run(firstMessage, plaintextFirstRecord []byte) (*HandshakeResult, error) {
	outer, err := ParseClientHello(firstMessage)
	if err != nil {
		return nil, err
	}
	s.outerCH = outer

	suite, err := NegotiateSuite(outer.CipherSuites)
	if err != nil {
		return nil, err
	}
	s.suite = suite
	s.outerTranscript = suite.Hash.New()

	if outer.KeyShareX25519 == nil {
		return nil, errors.New("tls13: no X25519 key share (HRR not supported by this engine)")
	}

	// ECH decision.
	if s.cfg.ECHDecrypter != nil {
		res, derr := s.cfg.ECHDecrypter.Handle(firstMessage)
		if derr != nil {
			return nil, derr
		}
		s.echState = res
		if res.Outcome == ech.OutcomeAccepted {
			inner, perr := ParseClientHello(res.Inner)
			if perr != nil {
				return nil, perr
			}
			s.innerCH = inner
			// Negotiate parameters from the inner hello.
			if isuite, ierr := NegotiateSuite(inner.CipherSuites); ierr == nil {
				s.suite = isuite
			}
			s.innerTranscript = s.suite.Hash.New()
			return s.runAccepted(plaintextFirstRecord)
		}
		return s.runRejected()
	}
	// No ECH configured: a normal handshake over the outer hello.
	return s.runPlain()
}

// runPlain handles a non-ECH (or ECH-disabled) handshake.
func (s *Server) runPlain() (*HandshakeResult, error) {
	ch := s.outerCH
	s.outerTranscript.Write(ch.Raw) // ordinary transcript starts with CH
	return s.finishHandshake(ch, false, nil, nil)
}

// runRejected completes the *outer* handshake normally but embeds retry
// configs in EncryptedExtensions. No inner transcript exists.
func (s *Server) runRejected() (*HandshakeResult, error) {
	ch := s.outerCH
	s.outerTranscript.Write(ch.Raw)
	return s.finishHandshake(ch, false, nil, s.cfg.RetryConfigs)
}

// runAccepted performs the ECH-accepted flow with the dual transcript.
func (s *Server) runAccepted(outerRecord []byte) (*HandshakeResult, error) {
	inner := s.innerCH

	// 1) ECDHE shared secret from the inner hello's key share.
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s.serverX25519 = priv
	peerPub, err := ecdh.X25519().NewPublicKey(inner.KeyShareX25519)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	s.shared = shared

	// 2) Build ServerHello with the accept-confirmation slot zeroed.
	shRandom := make([]byte, 32)
	if _, err := rand.Read(shRandom); err != nil {
		return nil, err
	}
	for i := 24; i < 32; i++ {
		shRandom[i] = 0
	}
	serverHello := buildServerHello(shRandom, inner.SessionID, s.suite, priv.PublicKey().Bytes())
	s.lastServerHello = serverHello

	// 3) Accept-confirmation transcript. Per RFC 9849 §7.2 and crypto/tls, after
	// ECH acceptance both peers use the RECONSTRUCTED ClientHelloInner as the
	// transcript start:
	//
	//	confirm_transcript = Hash(ClientHelloInner || ServerHelloECH)
	//	secret             = HKDF-Extract(salt="", IKM=ClientHelloInner.random)
	//	confirmation       = HKDF-Expand-Label(secret, "ech accept confirmation",
	//	                                     confirm_transcript, 8)
	//
	// ServerHelloECH is the ServerHello handshake message with the final 8 bytes
	// of its random field zeroed (the slot the confirmation then occupies).
	prk, err := hkdf.Extract(s.suite.Hash.New, inner.Random, nil)
	if err != nil {
		return nil, err
	}
	serverHelloECH := bytes.Clone(serverHello)
	// random begins at body offset 2; its last 8 bytes are at abs 30..38.
	for i := 30; i < 38; i++ {
		serverHelloECH[i] = 0
	}
	confirmHash := s.suite.Hash.New()
	confirmHash.Write(inner.Raw) // reconstructed ClientHelloInner, full message
	confirmHash.Write(serverHelloECH)
	confirmation, err := hkdf.Expand(s.suite.Hash.New, prk,
		string(echHKDFLabel("ech accept confirmation", confirmHash.Sum(nil), 8)), 8)
	if err != nil {
		return nil, err
	}
	// Place the confirmation into the ServerHello random's final 8 bytes.
	copy(serverHello[4+2+24:4+2+32], confirmation)

	// 4) Send ServerHello in a plaintext handshake record, then the mandatory
	// dummy ChangeCipherSpec before the encrypted flight (RFC 8446 §5.1).
	if err := writeFull(s.conn, wrapRecord(RecordHandshake, serverHello)); err != nil {
		return nil, err
	}
	if sendDummyCCS {
		if err := writeFull(s.conn, DummyChangeCipherSpec()); err != nil {
			return nil, err
		}
	}

	// 5) After ServerHello the transcript switches to the inner hello.
	s.innerTranscript.Write(inner.Raw)
	s.innerTranscript.Write(serverHello)

	// 6) Handshake traffic keys from the INNER transcript (CH_inner || SH) and
	// the shared secret, per RFC 8446 §7.1.
	early := earlySecret(s.suite)
	hk := deriveHandshakeKeysWithTranscript(s.suite, early, shared, s.innerTranscript.Sum(nil))
	serverHTS := hk.serverHandshakeTraffic
	clientHTS := hk.clientHandshakeTraffic

	srvTK := s.suite.trafficKey(serverHTS)
	cliTK := s.suite.trafficKey(clientHTS)
	srvAEAD, err := s.suite.newAEAD(srvTK.key)
	if err != nil {
		return nil, err
	}
	cliAEAD, err := s.suite.newAEAD(cliTK.key)
	if err != nil {
		return nil, err
	}
	srvProt := newProtector(srvAEAD, srvTK.iv)
	cliProt := newProtector(cliAEAD, cliTK.iv)

	return s.writeEncryptedFlight(inner, srvProt, cliProt, true, nil, hk)
}

// finishHandshake is the shared non-ECH / rejected path: ordinary transcript,
// no accept confirmation, optional retry configs.
func (s *Server) finishHandshake(ch *ClientHelloInfo, accepted bool, _, retryConfigs []byte) (*HandshakeResult, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s.serverX25519 = priv
	peerPub, err := ecdh.X25519().NewPublicKey(ch.KeyShareX25519)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	s.shared = shared

	shRandom := make([]byte, 32)
	if _, err := rand.Read(shRandom); err != nil {
		return nil, err
	}
	serverHello := buildServerHello(shRandom, ch.SessionID, s.suite, priv.PublicKey().Bytes())
	s.lastServerHello = serverHello
	if err := writeFull(s.conn, wrapRecord(RecordHandshake, serverHello)); err != nil {
		return nil, err
	}
	// Mandatory middlebox-compatibility CCS before the encrypted flight.
	if sendDummyCCS {
		if err := writeFull(s.conn, DummyChangeCipherSpec()); err != nil {
			return nil, err
		}
	}
	s.outerTranscript.Write(serverHello)

	early := earlySecret(s.suite)
	trHash := s.outerTranscript.Sum(nil)
	hk := deriveHandshakeKeysWithTranscript(s.suite, early, shared, trHash)
	srvTK := s.suite.trafficKey(hk.serverHandshakeTraffic)
	cliTK := s.suite.trafficKey(hk.clientHandshakeTraffic)
	srvAEAD, _ := s.suite.newAEAD(srvTK.key)
	cliAEAD, _ := s.suite.newAEAD(cliTK.key)
	srvProt := newProtector(srvAEAD, srvTK.iv)
	cliProt := newProtector(cliAEAD, cliTK.iv)

	return s.writeEncryptedFlight(ch, srvProt, cliProt, accepted, retryConfigs, hk)
}

// writeEncryptedFlight emits EE, Certificate, CertificateVerify, Finished
// under handshake keys, then reads and verifies the client Finished. hk holds
// the already-derived handshake traffic secrets for this connection.
func (s *Server) writeEncryptedFlight(ch *ClientHelloInfo, srvProt, cliProt *protector, accepted bool, retryConfigs []byte, hk *handshakeKeys) (*HandshakeResult, error) {
	transcript := s.activeTranscript()

	ee := buildEncryptedExtensions(retryConfigs)
	cert := buildCertificate(s.activeCredential().Certificate)

	// CertificateVerify signs the transcript up to and INCLUDING the
	// Certificate message: Hash(ClientHello || ServerHello ||
	// EncryptedExtensions || Certificate). The messages must be in the
	// transcript before computing the signature, per RFC 8446 §4.4.3.
	transcript.Write(ee)
	transcript.Write(cert)
	cv, err := buildCertificateVerify(s.activeCredential(), transcript.Sum(nil))
	if err != nil {
		return nil, err
	}
	transcript.Write(cv)

	// Server Finished keyed from the server handshake traffic secret, over the
	// transcript covering CH..CV (the server Finished is not yet included).
	sFinKey := s.suite.finishedKey(hk.serverHandshakeTraffic)
	verifyData := s.suite.finishedMAC(sFinKey, transcript.Sum(nil))
	fin := buildFinished(verifyData)

	// Extend the running transcript with the server Finished. Its digest is
	// exactly Hash(CH..CV || Finished), which is what the client Finished MAC
	// is computed over.
	transcript.Write(fin)
	for _, msg := range [][]byte{ee, cert, cv, fin} {
		if err := writeFull(s.conn, srvProt.Seal(RecordHandshake, msg)); err != nil {
			return nil, err
		}
	}

	// Read client Finished (one encrypted record).
	rec, err := readOneRecord(s.conn)
	if err != nil {
		return nil, err
	}
	innerType, plain, err := cliProt.Open(rec)
	if err != nil {
		return nil, err
	}
	if innerType != RecordHandshake || len(plain) < 4 || plain[0] != TypeFinished {
		return nil, errors.New("tls13: expected client Finished")
	}
	clientVerify := plain[4:]

	// Expected client verify_data = HMAC(finished_key(cHTS), running transcript
	// digest after the server Finished).
	cFinKey := s.suite.finishedKey(hk.clientHandshakeTraffic)
	expect := s.suite.finishedMAC(cFinKey, transcript.Sum(nil))
	if !bytes.Equal(expect, clientVerify) {
		return nil, errors.New("tls13: client Finished verify_data mismatch")
	}

	res := &HandshakeResult{
		ECHAccepted: accepted,
		SuiteID:     s.suite.ID,
		OuterSNI:    s.outerCH.ServerName,
	}
	if s.innerCH != nil {
		res.InnerSNI = s.innerCH.ServerName
	}
	return res, nil
}

func (s *Server) activeTranscript() hash.Hash {
	if s.innerTranscript != nil {
		return s.innerTranscript
	}
	return s.outerTranscript
}

func (s *Server) activeCredential() *Credential {
	if s.innerCH != nil && s.cfg.AcceptedCredential != nil {
		return s.cfg.AcceptedCredential
	}
	return s.cfg.Credential
}

// deriveHandshakeKeysWithTranscript applies Derive-Secret against the live
// transcript for the non-ECH path (RFC 8446 §7.1).
func deriveHandshakeKeysWithTranscript(suite *Suite, early, shared, transcriptHash []byte) *handshakeKeys {
	// "derived" is a Derive-Secret with an empty transcript -> Hash("") context.
	derived := deriveSecret(suite, early, "derived", nil)
	handshakeSecret := extract(suite.Hash.New, shared, derived)
	cHTS := deriveSecret(suite, handshakeSecret, "c hs traffic", transcriptHash)
	sHTS := deriveSecret(suite, handshakeSecret, "s hs traffic", transcriptHash)
	return &handshakeKeys{cHTS, sHTS}
}

// wrapRecord frames a plaintext handshake message (used pre-handshake-keys).
func wrapRecord(typ uint8, msg []byte) []byte {
	out := make([]byte, 5+len(msg))
	out[0] = typ
	out[1], out[2] = 0x03, 0x03
	out[3], out[4] = byte(len(msg)>>8), byte(len(msg))
	copy(out[5:], msg)
	return out
}

// writeFull writes the entire buffer, retrying on short writes. net.Conn.Write
// is not guaranteed to consume all bytes in one call, so relying on it can
// truncate large records (e.g. the Certificate message), which a peer then
// reports as a bad record MAC.
func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func readOneRecord(r io.Reader) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	n := int(header[3])<<8 | int(header[4])
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

// readNonCCSRecord reads records, discarding any dummy change_cipher_spec
// records (RFC 8446 §5.1), and returns the first record of any other type.
// CCS carries no keying material and must not enter the transcript.
func readNonCCSRecord(r io.Reader) ([]byte, error) {
	for {
		rec, err := readOneRecord(r)
		if err != nil {
			return nil, err
		}
		if rec[0] != RecordChangeCipherSpec {
			return rec, nil
		}
	}
}

// echHKDFLabel encodes the TLS 1.3 HkdfLabel structure for ECH confirmation.
func echHKDFLabel(label string, context []byte, length int) []byte {
	full := "tls13 " + label
	return encodeHkdfLabel(full, context, length)
}

func newTLSErr(msg string) error { return errors.New("tls13: " + msg) }

// keep crypto.Hash referenced for interface documentation.
var _ crypto.Hash
