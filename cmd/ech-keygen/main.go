// ech-keygen generates an ECH key pair and writes the private key plus the
// public ECHConfig to a PEM file. It also prints the base64 ECHConfigList
// suitable for publication in DNS HTTPS/SVCB records.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"

	"echfront/internal/ech"
)

func main() {
	var (
		publicName = flag.String("public-name", "", "outer/public DNS name published in the ECHConfig (required)")
		out        = flag.String("out", "ech-key.pem", "output PEM file for the private key + config")
		configID   = flag.Int("config-id", 0, "numeric ECHConfig id echoed by clients (key rotation)")
		maxName    = flag.Int("max-name-length", 64, "maximum inner name length used for padding (0 = unknown)")
		kem        = flag.Uint("kem", uint(ech.KEMX25519HKDFSHA256), "HPKE KEM id")
	)
	flag.Parse()

	if *publicName == "" {
		fmt.Fprintln(os.Stderr, "ech-keygen: -public-name is required")
		os.Exit(2)
	}

	cfg, err := ech.NewKeyPair(nil, uint16(*kem), uint8(*configID), *publicName, uint8(*maxName), ech.DefaultCipherSuites)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ech-keygen: %v\n", err)
		os.Exit(1)
	}
	if err := cfg.WritePEM(*out); err != nil {
		fmt.Fprintf(os.Stderr, "ech-keygen: write: %v\n", err)
		os.Exit(1)
	}

	list, err := ech.ConfigList([]*ech.Config{cfg})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ech-keygen: config list: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Wrote ECH private key + config to %s\n", *out)
	fmt.Printf("Public name : %s\n", cfg.PublicName)
	fmt.Printf("Config id   : %d\n", cfg.ConfigID)
	fmt.Printf("KEM         : 0x%04x\n", cfg.KEMID)
	fmt.Printf("ECHConfigList (base64, for the DNS ech= parameter):\n%s\n",
		base64.StdEncoding.EncodeToString(list))
}
