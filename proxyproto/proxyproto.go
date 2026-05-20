// Package proxyproto wraps net.Listener with PROXY protocol v1/v2
// parsing for listeners that sit behind L4 load balancers or
// Cloudflare Spectrum.
package proxyproto

import (
	"errors"
	"fmt"
	"net"
	"time"

	pp "github.com/pires/go-proxyproto"
)

// Mode controls how the wrapped listener treats incoming connections.
type Mode int

const (
	// ModeUse accepts both PROXY-prefixed and bare connections; from
	// trusted peers the header is parsed, otherwise it is ignored.
	ModeUse Mode = iota
	// ModeRequire rejects any connection that does not present a PROXY
	// header from a trusted peer.
	ModeRequire
)

// Wrap returns a net.Listener that decorates ln with PROXY-protocol
// handling. trustedCIDRs is a list of CIDRs whose source IPs are
// permitted to send PROXY headers; connections from other peers either
// pass through (ModeUse) or are rejected (ModeRequire).
//
// When trustedCIDRs is empty, ModeUse is a no-op (returns ln unchanged)
// and ModeRequire rejects every connection.
func Wrap(ln net.Listener, mode Mode, trustedCIDRs []string) (net.Listener, error) {
	if len(trustedCIDRs) == 0 && mode == ModeUse {
		return ln, nil
	}

	cidrs, err := parseCIDRs(trustedCIDRs)
	if err != nil {
		return nil, err
	}

	policy := func(upstream net.Addr) (pp.Policy, error) {
		if !cidrContains(cidrs, upstream) {
			if mode == ModeRequire {
				return pp.REJECT, fmt.Errorf("PROXY protocol required but peer %s not in trust list", upstream)
			}
			return pp.IGNORE, nil
		}
		switch mode {
		case ModeRequire:
			return pp.REQUIRE, nil
		default:
			return pp.USE, nil
		}
	}

	return &pp.Listener{
		Listener:          ln,
		Policy:            func(upstream net.Addr) (pp.Policy, error) { return policy(upstream) },
		ReadHeaderTimeout: 5 * time.Second,
	}, nil
}

func parseCIDRs(in []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(in))
	for _, c := range in {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			// Allow bare IPs by promoting to /32 or /128.
			if ip := net.ParseIP(c); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				_, n, err = net.ParseCIDR(fmt.Sprintf("%s/%d", c, bits))
			}
			if err != nil {
				return nil, fmt.Errorf("bad CIDR %q: %w", c, err)
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func cidrContains(cidrs []*net.IPNet, addr net.Addr) bool {
	ip := addrIP(addr)
	if ip == nil {
		return false
	}
	for _, c := range cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

func addrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	}
	// Last resort: try to split host:port.
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return net.ParseIP(host)
	}
	return nil
}

// ErrPolicyReject is returned when ModeRequire rejects a peer.
var ErrPolicyReject = errors.New("proxy protocol policy reject")
