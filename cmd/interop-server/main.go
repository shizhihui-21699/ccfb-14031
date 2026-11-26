// interop-server runs our TLS 1.3 engine on a real TCP socket, intended for
// interoperability testing with external clients (openssl s_client, curl, and
// the crypto/tls client exercised by the package tests).
package main

import (
	"flag"
	"fmt"
	"net"

	"echfront/internal/tls13"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:4443", "listen address")
	flag.Parse()

	cred, err := tls13.SelfSignedCredential([]string{"localhost", "public.example", "secret.therapy.example"})
	if err != nil {
		panic(err)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		panic(err)
	}
	fmt.Println("listening on", *addr)
	for {
		sc, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			rec, err := tls13.ReadOneRecordExported(c)
			if err != nil {
				fmt.Println("read:", err)
				return
			}
			srv := tls13.NewServer(tls13.ServerConfig{Credential: cred}, c)
			res, err := srv.RunExported(rec)
			fmt.Printf("handshake res=%v err=%v\n", res, err)
		}(sc)
	}
}
