package miu

import (
	crand "crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// EndpointPool resolves a destination dial address for each newly dialed outer lane.
//
// For a regular "host:port" specification, Resolve always returns that exact address.
// For an IPv6 CIDR prefix with port (such as "[2001:db8:abcd:1234::/64]:443", mask /32../120),
// each Resolve selects a fresh cryptographically random host address inside the prefix (excluding the
// RFC 4291 all-zero subnet-router anycast address), spreading pooled lanes across distinct target IPv6
// addresses when paired with Linux AnyIP on the server.
type EndpointPool struct {
	fixed  string
	prefix netip.Prefix
	port   string
}

// ParseEndpointPool parses either "host:port" or "[ipv6-prefix/mask]:port".
func ParseEndpointPool(spec string) (*EndpointPool, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(spec))
	if err != nil {
		return nil, err
	}
	if host == "" {
		return nil, errors.New("miu: empty host in server address")
	}
	if !strings.Contains(host, "/") {
		return &EndpointPool{fixed: net.JoinHostPort(host, port)}, nil
	}
	pfx, err := netip.ParsePrefix(host)
	if err != nil {
		return nil, fmt.Errorf("miu: invalid IPv6 prefix %q: %w", host, err)
	}
	if !pfx.Addr().Is6() || pfx.Bits() < 32 || pfx.Bits() > 120 {
		return nil, fmt.Errorf("miu: prefix %q must be IPv6 with mask /32../120", host)
	}
	return &EndpointPool{prefix: pfx.Masked(), port: port}, nil
}

// IsPrefix reports whether this pool rotates across an IPv6 prefix.
func (p *EndpointPool) IsPrefix() bool { return p.fixed == "" }

// DefaultSNI returns the host portion when fixed, or empty for a prefix pool.
func (p *EndpointPool) DefaultSNI() string {
	if p.fixed != "" {
		h, _, _ := net.SplitHostPort(p.fixed)
		return h
	}
	return ""
}

// Resolve returns a dialable "host:port" string for the next outer lane.
func (p *EndpointPool) Resolve() (string, error) {
	if p.fixed != "" {
		return p.fixed, nil
	}
	base := p.prefix.Addr().As16()
	bits := p.prefix.Bits()
	fullBytes := bits / 8
	remBits := uint(bits % 8)
	var rnd [16]byte
	for tries := 0; tries < 8; tries++ {
		if _, err := crand.Read(rnd[:]); err != nil {
			return "", err
		}
		var out [16]byte
		copy(out[:fullBytes], base[:fullBytes])
		if fullBytes < 16 {
			mask := byte(0xff << (8 - remBits))
			out[fullBytes] = (base[fullBytes] & mask) | (rnd[fullBytes] & ^mask)
			copy(out[fullBytes+1:], rnd[fullBytes+1:])
		}
		hostZero := true
		if fullBytes < 16 {
			mask := byte(0xff << (8 - remBits))
			if out[fullBytes]&^mask != 0 {
				hostZero = false
			}
			for i := fullBytes + 1; i < 16; i++ {
				if out[i] != 0 {
					hostZero = false
					break
				}
			}
		}
		if !hostZero {
			return net.JoinHostPort(netip.AddrFrom16(out).String(), p.port), nil
		}
	}
	base[15] |= 1
	return net.JoinHostPort(netip.AddrFrom16(base).String(), p.port), nil
}
