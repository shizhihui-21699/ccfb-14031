// ech-backend is a small TLS 1.3 origin used to demo the split proxy. It
// serves a per-SNI greeting and can be configured either as a real origin
// (receiving decrypted inner ClientHellos) or as the public-name reject
// endpoint (completing outer handshakes and advertising retry configs).
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
)

func main() {
	var (
		addr     = flag.String("listen", ":8443", "listen address")
		certFile = flag.String("cert", "", "TLS certificate PEM (required)")
		keyFile  = flag.String("key", "", "TLS private key PEM (required)")
		name     = flag.String("name", "backend", "name returned in the HTTP greeting")
	)
	flag.Parse()

	if *certFile == "" || *keyFile == "" {
		log.Fatal("ech-backend: -cert and -key are required")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sni := "(none)"
		if r.TLS != nil {
			sni = r.TLS.ServerName
		}
		fmt.Fprintf(w, "backend=%s sni=%s negotiated=tls1.3\n", *name, sni)
	})

	srv := &http.Server{
		Addr:    *addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Go's stdlib terminates TLS itself here; the proxy in front has
			// already handled ECH and forwarded the inner ClientHello.
		},
	}
	log.Printf("ech-backend %q listening on %s", *name, *addr)
	log.Fatal(srv.ListenAndServeTLS(*certFile, *keyFile))
}
