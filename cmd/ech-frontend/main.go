// ech-frontend is the split-mode Encrypted Client Hello proxy.
//
// It terminates TCP, inspects exactly one ClientHello per connection, and
// splices the raw TLS stream to a backend selected by SNI:
//
//   - no ECH extension      -> forward untouched (legacy browsers unaffected)
//   - ECH accepted          -> forward the decrypted ClientHelloInner, routed
//                              by the encrypted inner SNI
//   - ECH attempted/failed  -> forward the outer stream to the public-name
//                              reject endpoint, which sends retry configs
//
// All steady-state bytes travel through kernel splice; HPKE work is bounded by
// a worker pool, so the proxy does not become a decryption bottleneck.
package main

import (
	"encoding/json"
	"expvar"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"echfront/internal/ech"
	"echfront/internal/proxy"
)

// routeEntry is one line of the routing config: an SNI name and its backend.
type routeEntry struct {
	SNI     string `json:"sni"`
	Backend string `json:"backend"`
}

type routeConfig struct {
	DefaultBackend string       `json:"default_backend"`
	Routes         []routeEntry `json:"routes"`
}

func main() {
	var (
		listen    = flag.String("listen", ":443", "client-facing listen address")
		echKeyPEM = flag.String("ech-keys", "", "PEM file of ECH private key + config")
		routesF   = flag.String("routes", "", "JSON routing file")
		debug     = flag.String("debug-addr", "", "optional HTTP debug/metrics address")
		workers   = flag.Int("decrypt-workers", 0, "max concurrent HPKE operations (0 = auto)")
		idleTO    = flag.Duration("idle-timeout", 0, "spliced connection idle timeout (0 = none)")
	)
	flag.Parse()

	router := proxy.NewRouter()
	if *routesF != "" {
		loadRoutes(*routesF, router)
	} else {
		log.Fatal("ech-frontend: -routes is required")
	}

	cfg := proxy.Config{
		Listen:         *listen,
		Router:         router,
		DecryptWorkers: *workers,
		IdleTimeout:    *idleTO,
		DialTimeout:    5 * time.Second,
		ReadTimeout:    10 * time.Second,
	}

	if *echKeyPEM != "" {
		configs, err := ech.LoadPEM(*echKeyPEM)
		if err != nil {
			log.Fatalf("load ECH keys: %v", err)
		}
		dec, err := ech.NewDecrypter(configs)
		if err != nil {
			log.Fatalf("build decrypter: %v", err)
		}
		cfg.Decrypter = dec
		log.Printf("loaded %d ECH config(s)", len(configs))
	} else {
		log.Printf("no ECH keys: running in plain TLS passthrough mode")
	}

	fe, err := proxy.New(cfg)
	if err != nil {
		log.Fatalf("frontend: %v", err)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	log.Printf("ech-frontend listening on %s", *listen)

	if *debug != "" {
		publishMetrics(fe, *debug)
	}

	go func() {
		if err := fe.Serve(ln); err != nil {
			log.Printf("serve: %v", err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("shutting down")
	_ = ln.Close()
	fe.Close()
}

func loadRoutes(path string, router *proxy.Router) {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read routes: %v", err)
	}
	var rc routeConfig
	if err := json.Unmarshal(data, &rc); err != nil {
		log.Fatalf("parse routes: %v", err)
	}
	table := make(map[string]string, len(rc.Routes))
	for _, r := range rc.Routes {
		table[r.SNI] = r.Backend
	}
	router.Replace(table, rc.DefaultBackend)
	log.Printf("loaded %d route(s), default backend %q", len(rc.Routes), rc.DefaultBackend)
}

// publishMetrics exposes counters over expvar at /debug/vars.
func publishMetrics(fe *proxy.Frontend, addr string) {
	expvar.Publish("echfrontend", expvar.Func(func() any {
		s := fe.Stats()
		return map[string]int64{
			"total":        s.Total.Load(),
			"plain":        s.Plain.Load(),
			"accepted":     s.Accepted.Load(),
			"rejected":     s.Rejected.Load(),
			"no_route":     s.NoRoute.Load(),
			"non_tls":      s.NonTLS.Load(),
			"dial_failed":  s.DialFailed.Load(),
			"read_timeout": s.ReadTimeout.Load(),
			"bytes_up":     s.BytesUp.Load(),
			"bytes_down":   s.BytesDown.Load(),
		}
	}))
	go func() {
		log.Printf("debug metrics on http://%s/debug/vars", addr)
		if err := http.ListenAndServe(addr, nil); err != nil {
			log.Printf("debug server: %v", err)
		}
	}()
}
