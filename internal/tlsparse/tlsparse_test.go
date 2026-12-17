package tlsparse

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
)

// captureClientHello returns the first TLS record a Go client sends for sni.
func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c, s := net.Pipe()
	go func() {
		_ = tls.Client(c, &tls.Config{ServerName: sni, InsecureSkipVerify: sni == ""}).Handshake()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(s, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(s, body); err != nil {
		t.Fatal(err)
	}
	s.Close()
	c.Close()
	return append(hdr, body...)
}

func TestSNI_RealClientHello(t *testing.T) {
	ch := captureClientHello(t, "discord.com")
	name, off, ok := SNI(ch)
	if !ok || name != "discord.com" {
		t.Fatalf("got %q %v", name, ok)
	}
	if string(ch[off:off+11]) != "discord.com" {
		t.Fatalf("offset %d wrong", off)
	}
}

func TestSNI_TruncatedRecord(t *testing.T) {
	ch := captureClientHello(t, "discord.com")
	_, off, _ := SNI(ch)
	if name, _, ok := SNI(ch[:off+11]); !ok || name != "discord.com" {
		t.Fatalf("truncated after sni: %q %v", name, ok)
	}
	for n := 0; n < off+11; n++ {
		if _, _, ok := SNI(ch[:n]); ok {
			t.Fatalf("len %d: ok should be false", n)
		}
	}
}

func TestSNI_NoSNI(t *testing.T) {
	if _, _, ok := SNI(captureClientHello(t, "")); ok {
		t.Fatal("ok should be false")
	}
}

func TestIsClientHello(t *testing.T) {
	if !IsClientHello(captureClientHello(t, "discord.com")) {
		t.Fatal("real ClientHello not detected")
	}
	if IsClientHello([]byte{0x17, 3, 3, 0, 5, 1}) || IsClientHello([]byte{0x16, 3, 1}) {
		t.Fatal("false positive")
	}
}

func TestFakeClientHello(t *testing.T) {
	f := FakeClientHello("www.google.com", 517)
	if len(f) != 517 || !IsClientHello(f) {
		t.Fatalf("len %d", len(f))
	}
	if name, _, ok := SNI(f); !ok || name != "www.google.com" {
		t.Fatalf("sni %q %v", name, ok)
	}
	if small := FakeClientHello("www.google.com", 10); !IsClientHello(small) || len(small) < 10 {
		t.Fatalf("small len %d", len(small))
	}
}
