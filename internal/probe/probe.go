// Package probe tests whether Discord and Roblox are reachable and why not.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"dsk/internal/dnsmsg"
	"dsk/internal/doh"
)

type TLSResult int

const (
	TLSOk TLSResult = iota
	TLSReset
	TLSTimeout
	TLSError
)

func (r TLSResult) String() string {
	return [...]string{"ok", "reset", "timeout", "hata"}[r]
}

type HostResult struct {
	Host        string
	SystemIPs   []netip.Addr
	DoHIPs      []netip.Addr
	DNSPoisoned bool
	TLS         TLSResult
	Err         error
}

var ProbeHosts = []string{"discord.com", "gateway.discord.gg", "cdn.discordapp.com", "www.roblox.com", "apis.roblox.com"}

const tlsTimeout = 5 * time.Second

// SystemResolve resolves IPv4 addresses with the OS resolver.
func SystemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	return addrs, err
}

// CheckHost compares system DNS with DoH and tries a TLS handshake to the
// first system address with SNI host.
func CheckHost(ctx context.Context, host string, r doh.Resolver, sys func(context.Context, string) ([]netip.Addr, error)) HostResult {
	return checkHost(ctx, host, r, sys, "443", nil)
}

func CheckAll(ctx context.Context, r doh.Resolver) []HostResult {
	out := make([]HostResult, len(ProbeHosts))
	for i, h := range ProbeHosts {
		out[i] = CheckHost(ctx, h, r, SystemResolve)
	}
	return out
}

func checkHost(ctx context.Context, host string, r doh.Resolver, sys func(context.Context, string) ([]netip.Addr, error), port string, roots *x509.CertPool) HostResult {
	res := HostResult{Host: host, TLS: TLSError}
	res.SystemIPs, _ = sys(ctx, host)
	res.DoHIPs, _, _ = r.Resolve(ctx, host, dnsmsg.TypeA)
	res.DNSPoisoned = len(res.SystemIPs) > 0 && len(res.DoHIPs) > 0 && disjoint(res.SystemIPs, res.DoHIPs)
	if len(res.SystemIPs) == 0 {
		res.Err = errors.New("sistem DNS cevap vermedi")
		return res
	}
	res.TLS, res.Err = handshake(ctx, net.JoinHostPort(res.SystemIPs[0].String(), port), host, roots)
	return res
}

func disjoint(a, b []netip.Addr) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return false
			}
		}
	}
	return true
}

func handshake(ctx context.Context, addr, host string, roots *x509.CertPool) (TLSResult, error) {
	ctx, cancel := context.WithTimeout(ctx, tlsTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: roots}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
		return TLSOk, nil
	}
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return TLSTimeout, err
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.Errno(10054)) || errors.Is(err, io.EOF):
		return TLSReset, err
	}
	return TLSError, err
}
