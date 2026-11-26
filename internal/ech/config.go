// Package ech implements the server side of Encrypted Client Hello (ECH) as
// defined in RFC 9849, at the wire level.
//
// It deliberately works on raw ClientHello bytes rather than crypto/tls
// messages, because the frontend that uses this package is a split-mode
// proxy: it only peeks at the outer ClientHello, decrypts the inner one, and
// then splices the TCP connection to a backend. It never terminates TLS for
// proxied sites.
package ech

import (
	"crypto/hpke"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/cryptobyte"
)

// RFC 9849 / RFC 9180 identifiers.
const (
	// VersionECH is the version carried by both ECHConfig and the
	// encrypted_client_hello extension (RFC 9849 §4).
	VersionECH uint16 = 0xfe0d

	// ExtensionECH is the TLS extension number for encrypted_client_hello.
	ExtensionECH uint16 = 0xfe0d
	// ExtensionECHOuterExtensions is the inner-only ech_outer_extensions type.
	ExtensionECHOuterExtensions uint16 = 0xfd00
	// ExtensionPadding is the padding extension type (RFC 7685).
	ExtensionPadding uint16 = 0x0015
	// ExtensionServerName is the server_name extension type (RFC 6066).
	ExtensionServerName uint16 = 0x0000
	// ExtensionSupportedVersions is the supported_versions extension type.
	ExtensionSupportedVersions uint16 = 0x002b

	// InnerECHExtByte is the sole body byte of the inner ClientHello's
	// encrypted_client_hello extension (RFC 9849 §5).
	InnerECHExtByte uint8 = 1
	// OuterECHExtByte marks an outer ClientHello ECH extension.
	OuterECHExtByte uint8 = 0
)

// HPKE ciphersuite identifiers (RFC 9180 §7).
const (
	KEMX25519HKDFSHA256     uint16 = 0x0020
	KEMP256HKDFSHA256       uint16 = 0x0010
	KDFHKDFSHA256           uint16 = 0x0001
	KDFHKDFSHA384           uint16 = 0x0002
	KDFHKDFSHA512           uint16 = 0x0003
	AEADAES128GCM           uint16 = 0x0001
	AEADAES256GCM           uint16 = 0x0002
	AEADChaCha20Poly1305    uint16 = 0x0003
)

// CipherSuite is one (KDF, AEAD) pair offered inside an ECHConfig.
type CipherSuite struct {
	KDFID  uint16
	AEADID uint16
}

// DefaultCipherSuites are the AEAD/KDF pairs every deployment should offer;
// the KEM is fixed per config instead.
var DefaultCipherSuites = []CipherSuite{
	{KDFHKDFSHA256, AEADAES128GCM},
	{KDFHKDFSHA256, AEADChaCha20Poly1305},
	{KDFHKDFSHA384, AEADAES256GCM},
}

// Config is a parsed ECHConfig together with the private key needed to
// decrypt ClientHellos encrypted to it.
type Config struct {
	// Raw is the on-the-wire ECHConfig structure (RFC 9849 §4), exactly as it
	// appears inside an ECHConfigList and HPKE info. It must be handed to
	// clients byte-for-byte.
	Raw []byte

	Version       uint16
	ConfigID      uint8
	KEMID         uint16
	PublicKey     []byte
	CipherSuites  []CipherSuite
	MaxNameLength uint8
	PublicName    string
	Extensions    []Extension

	// PrivateKey is the RFC 9180 SerializePrivateKey output. It is never part
	// of the wire config.
	PrivateKey []byte

	// Cached, instantiated HPKE objects.
	kem hpke.KEM
	key hpke.PrivateKey
}

// Extension is a raw ECHConfig extension.
type Extension struct {
	Type uint16
	Data []byte
}

// NewKeyPair generates a fresh ECH config and its matching private key.
//
// kemID selects the HPKE KEM, configID is the operator-chosen identifier a
// client echoes back (useful for key rotation), publicName is the outer SNI
// name published in DNS, and maxNameLength drives inner ClientHello padding.
func NewKeyPair(randReader func([]byte) error, kemID uint16, configID uint8, publicName string, maxNameLength uint8, suites []CipherSuite) (*Config, error) {
	if len(suites) == 0 {
		suites = DefaultCipherSuites
	}
	if maxNameLength == 0 {
		// RFC 9849 §6: a value of zero means "no longest inner name is known".
		maxNameLength = 0
	}
	if !validDNSName(publicName) {
		return nil, fmt.Errorf("ech: invalid public name %q", publicName)
	}

	kem, err := hpke.NewKEM(kemID)
	if err != nil {
		return nil, fmt.Errorf("ech: unsupported KEM 0x%04x: %w", kemID, err)
	}
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("ech: key generation failed: %w", err)
	}
	pubBytes := priv.PublicKey().Bytes()
	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, err
	}

	c := &Config{
		Version:       VersionECH,
		ConfigID:      configID,
		KEMID:         kemID,
		PublicKey:     pubBytes,
		CipherSuites:  suites,
		MaxNameLength: maxNameLength,
		PublicName:    publicName,
		PrivateKey:    privBytes,
		kem:           kem,
		key:           priv,
	}
	c.Raw = c.marshalConfig()
	if randReader != nil {
		// Reserved hook: crypto/rand is used inside hpke; the argument exists
		// so tests can pin deterministic IKM through DeriveKeyPair instead.
		_ = randReader
	}
	return c, nil
}

// marshalConfig produces the RFC 9849 §4 ECHConfig (without any list framing).
func (c *Config) marshalConfig() []byte {
	var body cryptobyte.Builder
	body.AddUint8(c.ConfigID)
	body.AddUint16(c.KEMID)
	body.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c.PublicKey) })
	body.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, cs := range c.CipherSuites {
			b.AddUint16(cs.KDFID)
			b.AddUint16(cs.AEADID)
		}
	})
	body.AddUint8(c.MaxNameLength)
	body.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(c.PublicName)) })
	body.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, ext := range c.Extensions {
			b.AddUint16(ext.Type)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ext.Data) })
		}
	})
	bodyBytes, _ := body.Bytes()

	var out cryptobyte.Builder
	out.AddUint16(c.Version)
	out.AddUint16(uint16(len(bodyBytes)))
	out.AddBytes(bodyBytes)
	wire, _ := out.Bytes()
	return wire
}

// ConfigList serializes configs into the ECHConfigList structure clients
// receive through DNS (the HTTPS/SVCB ech parameter): a two-byte length
// prefix followed by the concatenated ECHConfig values.
func ConfigList(configs []*Config) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range configs {
			b.AddBytes(c.Raw)
		}
	})
	return b.Bytes()
}

var (
	errMalformedConfigList = errors.New("ech: malformed ECHConfigList")
	errMalformedConfig     = errors.New("ech: malformed ECHConfig")
)

// ParseConfigList decodes an ECHConfigList (the DNS-published form) into its
// individual configs. Entries with an unsupported version are skipped, as
// RFC 9849 requires forward compatibility.
func ParseConfigList(list []byte) ([]*Config, error) {
	s := cryptobyte.String(list)
	var payload cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&payload) || !s.Empty() {
		return nil, errMalformedConfigList
	}
	var out []*Config
	for !payload.Empty() {
		if len(payload) < 4 {
			return nil, errMalformedConfig
		}
		configLen := int(payload[2])<<8 | int(payload[3])
		if len(payload) < 4+configLen {
			return nil, errMalformedConfig
		}
		raw := payload[:4+configLen]
		payload = payload[4+configLen:]

		cfg, err := parseConfig(raw)
		if err != nil {
			return nil, err
		}
		if cfg == nil {
			continue // unknown version: skip
		}
		out = append(out, cfg)
	}
	return out, nil
}

// parseConfig parses one ECHConfig. It returns (nil, nil) for a config whose
// version is not understood.
func parseConfig(raw []byte) (*Config, error) {
	s := cryptobyte.String(raw)
	c := &Config{Raw: append([]byte(nil), raw...)}
	var length uint16
	if !s.ReadUint16(&c.Version) || !s.ReadUint16(&length) ||
		len(raw) != int(length)+4 {
		return nil, errMalformedConfig
	}
	if c.Version != VersionECH {
		return nil, nil
	}
	if !s.ReadUint8(&c.ConfigID) ||
		!s.ReadUint16(&c.KEMID) ||
		!readUint16LengthPrefixed(&s, &c.PublicKey) {
		return nil, errMalformedConfig
	}
	var suites cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&suites) {
		return nil, errMalformedConfig
	}
	for !suites.Empty() {
		var cs CipherSuite
		if !suites.ReadUint16(&cs.KDFID) || !suites.ReadUint16(&cs.AEADID) {
			return nil, errMalformedConfig
		}
		c.CipherSuites = append(c.CipherSuites, cs)
	}
	if !s.ReadUint8(&c.MaxNameLength) {
		return nil, errMalformedConfig
	}
	var publicName cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&publicName) {
		return nil, errMalformedConfig
	}
	c.PublicName = string(publicName)
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) {
		return nil, errMalformedConfig
	}
	for !exts.Empty() {
		var e Extension
		if !exts.ReadUint16(&e.Type) ||
			!exts.ReadUint16LengthPrefixed((*cryptobyte.String)(&e.Data)) {
			return nil, errMalformedConfig
		}
		c.Extensions = append(c.Extensions, e)
	}
	return c, nil
}

// instantiate lazily builds the HPKE KEM/private-key handles.
func (c *Config) instantiate() error {
	if c.key != nil {
		return nil
	}
	if len(c.PrivateKey) == 0 {
		return errors.New("ech: config has no private key (public-only config cannot decrypt)")
	}
	kem, err := hpke.NewKEM(c.KEMID)
	if err != nil {
		return fmt.Errorf("ech: KEM 0x%04x unsupported: %w", c.KEMID, err)
	}
	key, err := kem.NewPrivateKey(c.PrivateKey)
	if err != nil {
		return fmt.Errorf("ech: invalid private key: %w", err)
	}
	c.kem, c.key = kem, key
	return nil
}

// MandatoryExtensionPresent reports whether the config carries an extension
// with the high-order bit set that this implementation does not understand.
// Such a config must not be selected (RFC 9849 §4.1).
func (c *Config) MandatoryExtensionPresent() bool {
	for _, e := range c.Extensions {
		if e.Type&0x8000 != 0 {
			return true
		}
	}
	return false
}

// SupportsSuite reports whether the config advertises the given KDF/AEAD.
func (c *Config) SupportsSuite(kdfID, aeadID uint16) bool {
	for _, cs := range c.CipherSuites {
		if cs.KDFID == kdfID && cs.AEADID == aeadID {
			return true
		}
	}
	return false
}

// PEM persistence. The private key and the public ECHConfig travel in one
// file, in two PEM blocks, matching the layout OpenSSL and most ECH tooling
// already understand.

const (
	pemTypeECHPrivateKey = "ECH PRIVATE KEY"
	pemTypeECHConfig     = "ECH CONFIG"
)

// MarshalPEM returns the PEM encoding of the private key plus config.
func (c *Config) MarshalPEM() []byte {
	var out []byte
	out = append(out, pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeECHPrivateKey,
		Bytes: c.PrivateKey,
	})...)
	out = append(out, pem.EncodeToMemory(&pem.Block{
		Type:  pemTypeECHConfig,
		Bytes: c.Raw,
	})...)
	return out
}

// WritePEM writes the key+config PEM to path (0600).
func (c *Config) WritePEM(path string) error {
	return os.WriteFile(path, c.MarshalPEM(), 0o600)
}

// LoadPEM reads one or more ECH key+config pairs from a PEM file.
func LoadPEM(path string) ([]*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePEM(data)
}

// ParsePEM decodes PEM blocks produced by MarshalPEM.
func ParsePEM(data []byte) ([]*Config, error) {
	var privs [][]byte
	var raws [][]byte
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		switch block.Type {
		case pemTypeECHPrivateKey:
			privs = append(privs, block.Bytes)
		case pemTypeECHConfig:
			raws = append(raws, block.Bytes)
		}
	}
	if len(privs) != len(raws) || len(raws) == 0 {
		return nil, errors.New("ech: PEM must contain matching ECH PRIVATE KEY and ECH CONFIG blocks")
	}
	out := make([]*Config, 0, len(raws))
	for i, raw := range raws {
		cfg, err := parseConfig(raw)
		if err != nil {
			return nil, err
		}
		if cfg == nil {
			continue
		}
		cfg.PrivateKey = append([]byte(nil), privs[i]...)
		out = append(out, cfg)
	}
	if len(out) == 0 {
		return nil, errors.New("ech: no supported ECH configs in PEM")
	}
	return out, nil
}

// validDNSName is a conservative DNS label check; the public name is also
// published in DNS, so strictness here only catches operator mistakes.
func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	labels := 0
	start := 0
	for i := 0; i <= len(name); i++ {
		if i != len(name) && name[i] != '.' {
			continue
		}
		label := name[start:i]
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for j := 0; j < len(label); j++ {
			ch := label[j]
			if ch == '-' && (j == 0 || j == len(label)-1) {
				return false
			}
			if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
				(ch >= '0' && ch <= '9') || ch == '-') {
				return false
			}
		}
		labels++
		start = i + 1
	}
	return labels >= 2
}
