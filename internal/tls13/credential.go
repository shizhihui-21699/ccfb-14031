package tls13

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"
)

// Credential is a certificate chain plus its private signing key.
type Credential struct {
	Certificate [][]byte
	PrivateKey  crypto.PrivateKey
	// SigScheme is the TLS 1.3 signature algorithm wire value to advertise.
	SigScheme uint16
}

// TLS 1.3 signature scheme values (RFC 8446 §4.2.3).
const (
	ECDSAP256SHA256 uint16 = 0x0403
	RSAPSSRSASHA256 uint16 = 0x0804
	Ed25519Scheme   uint16 = 0x0807
)

// SelfSignedCredential generates an in-memory ECDSA P-256 leaf valid for the
// given names. It is intended for tests and for the demo reject endpoint;
// production frontends load real chains from disk.
func SelfSignedCredential(names []string) (*Credential, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: firstOr(names, "ech-frontend")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return &Credential{Certificate: [][]byte{der}, PrivateKey: priv, SigScheme: ECDSAP256SHA256}, nil
}

func firstOr(names []string, fallback string) string {
	if len(names) > 0 {
		return names[0]
	}
	return fallback
}

// LoadCredential reads a cert/key pair from PEM files (the standard
// tls.LoadX509KeyPair layout) and maps the key type to a TLS 1.3 scheme.
func LoadCredential(certFile, keyFile string) (*Credential, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cred := &Credential{Certificate: pair.Certificate, PrivateKey: pair.PrivateKey}
	switch pair.PrivateKey.(type) {
	case *ecdsa.PrivateKey:
		cred.SigScheme = ECDSAP256SHA256
	case *rsa.PrivateKey:
		cred.SigScheme = RSAPSSRSASHA256
	case ed25519.PrivateKey:
		cred.SigScheme = Ed25519Scheme
	default:
		cred.SigScheme = ECDSAP256SHA256
	}
	return cred, nil
}
