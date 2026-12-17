package probe

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

type staticResolver []netip.Addr

func (s staticResolver) Resolve(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	return s, 300, nil
}

func sysReturns(ips ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

// closedPort returns a local port with nothing listening.
func closedPort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	return port
}

func TestCheckHost_Poisoned(t *testing.T) {
	r := staticResolver{netip.MustParseAddr("162.159.128.233")}
	res := checkHost(context.Background(), "discord.com", r, sysReturns("127.0.0.1"), closedPort(t), nil)
	if !res.DNSPoisoned || res.TLS == TLSOk {
		t.Fatalf("%+v", res)
	}
}

func TestCheckHost_Clean(t *testing.T) {
	r := staticResolver{netip.MustParseAddr("127.0.0.1")}
	if res := checkHost(context.Background(), "discord.com", r, sysReturns("127.0.0.1"), closedPort(t), nil); res.DNSPoisoned {
		t.Fatalf("%+v", res)
	}
}

func TestCheckHost_TLSOk(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	res := checkHost(context.Background(), "example.com", staticResolver{netip.MustParseAddr("127.0.0.1")}, sysReturns("127.0.0.1"), port, roots)
	if res.TLS != TLSOk {
		t.Fatalf("%+v", res)
	}
}

func TestCheckHost_TLSReset(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			c.(*net.TCPConn).SetLinger(0) // RST on close, like DPI
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	res := checkHost(context.Background(), "discord.com", staticResolver{}, sysReturns("127.0.0.1"), port, nil)
	if res.TLS != TLSReset {
		t.Fatalf("%+v", res)
	}
}
