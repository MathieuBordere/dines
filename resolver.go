// Package recurse is a recursive, DNSSEC-validating DNS resolver.
package recurse

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
)

// Config configures a Resolver.
type Config struct {
	// RootServers are the addresses of the DNS root servers.
	RootServers []netip.Addr

	// TrustAnchors are DS or DNSKEY records in presentation format. Without
	// any, answers are not validated.
	TrustAnchors []string

	// InsecureDomains lists domains below which validation is switched off,
	// for domains whose own DNSSEC setup is broken.
	InsecureDomains []string

	// AllowedClients limits who may ask questions. Others are ignored. An
	// empty list allows nobody.
	AllowedClients []netip.Prefix

	// AllowPrivateServers permits queries to name servers at private addresses.
	// Otherwise a malicious domain could point the resolver at the home network.
	AllowPrivateServers bool

	// DisableQNAMEMinimisation sends the full name to every server.
	DisableQNAMEMinimisation bool

	// AllowDSA accepts DSA/SHA-1 signatures. RFC 8624 forbids validators to do
	// so, because they are too weak. Zones signed only with DSA count as
	// unsigned when this is off.
	AllowDSA bool

	// CacheBytes bounds the memory used by the cache. Zero means the default.
	CacheBytes int64

	// Transport reaches other name servers. Nil means NetworkTransport().
	Transport Transport

	// Logger receives log records. Nil discards them.
	Logger *slog.Logger
}

// Transport sends a query to a name server and returns the reply. It returns an
// error once ctx ends, and never retries by itself. Network is "udp" or "tcp".
type Transport interface {
	Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error)
}

// NetworkTransport returns the Transport for the real network. Over UDP it uses
// a new random source port for every query, and ignores packets that come from
// elsewhere or whose ID or question does not match, as these may be forged.
func NetworkTransport() Transport {
	return networkTransport{}
}

type networkTransport struct{}

func (networkTransport) Exchange(ctx context.Context, network string, server netip.AddrPort, query []byte) ([]byte, error) {
	return nil, errNotImplemented
}

// Resolver answers DNS queries. It is safe for concurrent use.
type Resolver struct{}

var errNotImplemented = errors.New("not implemented")

// New starts a resolver. Close it to stop its background work.
func New(cfg Config) (*Resolver, error) {
	return nil, errNotImplemented
}

// Resolve answers one wire-format query from client that arrived over network,
// "udp" or "tcp". A nil result means the query must not be answered.
func (r *Resolver) Resolve(ctx context.Context, client netip.Addr, network string, query []byte) []byte {
	return nil
}

// Serve answers clients on both sockets until ctx ends, then finishes the
// queries in progress and returns nil.
func (r *Resolver) Serve(ctx context.Context, udp net.PacketConn, tcp net.Listener) error {
	return errNotImplemented
}

// Close stops background work and waits for it to finish.
func (r *Resolver) Close() error {
	return nil
}
