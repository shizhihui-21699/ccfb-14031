package proxy

import (
	"errors"
	"net"
	"strings"
	"sync"
)

// Backend is one upstream origin the frontend can splice to.
type Backend struct {
	// Addr is the dial address ("host:port") of the backend.
	Addr string
	// Names are the exact (ASCII, lowercased) SNI names served here.
	Names map[string]struct{}
}

// Router maps a TLS server name to a dial address. Implementations must be
// safe for concurrent use. The split proxy holds thousands of names, so the
// default implementation is a read-mostly map with atomic whole-table swaps
// for configuration reloads.
type Router struct {
	mu      sync.RWMutex
	byName  map[string]string // exact SNI -> backend addr
	default_ string            // catch-all, used for the ECH public name
}

// NewRouter creates an empty router.
func NewRouter() *Router {
	return &Router{byName: make(map[string]string)}
}

// AddBackend registers all of a backend's names.
func (r *Router) AddBackend(b Backend) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for name := range b.Names {
		r.byName[normalizeName(name)] = b.Addr
	}
}

// SetDefault sets the catch-all address (the ECH reject/public-name site).
func (r *Router) SetDefault(addr string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.default_ = addr
}

// Replace atomically swaps the whole name table (config reload).
func (r *Router) Replace(table map[string]string, defaultAddr string) {
	cp := make(map[string]string, len(table))
	for k, v := range table {
		cp[normalizeName(k)] = v
	}
	r.mu.Lock()
	r.byName = cp
	r.default_ = defaultAddr
	r.mu.Unlock()
}

// ErrNoRoute means no backend serves the requested name and no default is set.
var ErrNoRoute = errors.New("proxy: no route for server name")

// Route resolves a server name. An empty name uses the default backend.
func (r *Router) Route(name string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if addr, ok := r.byName[normalizeName(name)]; ok {
		return addr, nil
	}
	if r.default_ != "" {
		return r.default_, nil
	}
	return "", ErrNoRoute
}

func normalizeName(name string) string {
	// SNI names are ASCII; trim a trailing dot and lowercase for matching.
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return name
}

// dialer is the small dial surface the proxy needs, so tests can inject
// in-memory networks.
type dialer interface {
	Dial(network, address string) (net.Conn, error)
}

type netDialer struct{ d *net.Dialer }

func (n netDialer) Dial(network, address string) (net.Conn, error) {
	return n.d.Dial(network, address)
}
