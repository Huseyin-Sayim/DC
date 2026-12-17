package engine

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"

	"dsk/internal/desync"
	"dsk/internal/dnsmsg"
	"dsk/internal/packet"
	"dsk/internal/targets"
	"dsk/internal/tlsparse"
)

type fakeResolver struct {
	addrs []netip.Addr
	err   error
	calls int
}

func (f *fakeResolver) Resolve(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	f.calls++
	return f.addrs, 300, f.err
}

var (
	client  = netip.MustParseAddr("10.0.0.2")
	dnsSrv  = netip.MustParseAddr("192.168.1.1")
	cfAddr  = netip.MustParseAddr("162.159.128.233")
	client6 = netip.MustParseAddr("2a02::2")
	dnsSrv6 = netip.MustParseAddr("2a02::53")
)

func newHandlers(r *fakeResolver, s desync.Strategy) *Handlers {
	return &Handlers{Targets: targets.Default(), Resolver: r, Strategy: s}
}

func dnsQuery(src, dst netip.Addr, name string, qtype uint16) []byte {
	return packet.NewUDP(src, dst, 53000, 53, dnsmsg.BuildQuery(0x4242, name, qtype)).Serialize()
}

func mustParse(t *testing.T, b []byte) *packet.Packet {
	t.Helper()
	p, err := packet.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHandleDNS_TargetA(t *testing.T) {
	r := &fakeResolver{addrs: []netip.Addr{cfAddr}}
	h := newHandlers(r, desync.Strategy{})
	out := h.HandleDNS(context.Background(), dnsQuery(client, dnsSrv, "discord.com", dnsmsg.TypeA))
	if len(out) != 1 || !out[0].Inbound {
		t.Fatalf("out %+v", out)
	}
	p := mustParse(t, out[0].Data)
	if p.Src != dnsSrv || p.Dst != client || p.SrcPort != 53 || p.DstPort != 53000 {
		t.Fatalf("addresses not swapped: %+v", p)
	}
	addrs, _, _, err := dnsmsg.ParseAnswers(p.Payload, dnsmsg.TypeA)
	if err != nil || len(addrs) != 1 || addrs[0] != cfAddr || p.Payload[0] != 0x42 {
		t.Fatalf("answers %v %v", addrs, err)
	}
	if !h.Targets.HasIP(netip.MustParseAddr("162.159.128.233")) {
		t.Fatal("ip not learned")
	}
}

func TestHandleDNS_TargetAAAA_Empty(t *testing.T) {
	r := &fakeResolver{}
	out := newHandlers(r, desync.Strategy{}).HandleDNS(context.Background(), dnsQuery(client, dnsSrv, "www.roblox.com", dnsmsg.TypeAAAA))
	if len(out) != 1 || !out[0].Inbound || r.calls != 0 {
		t.Fatalf("out %+v calls %d", out, r.calls)
	}
	addrs, _, rcode, err := dnsmsg.ParseAnswers(mustParse(t, out[0].Data).Payload, dnsmsg.TypeAAAA)
	if err != nil || rcode != 0 || len(addrs) != 0 {
		t.Fatalf("%v %d %v", addrs, rcode, err)
	}
}

func TestHandleDNS_TargetHTTPSType_Empty(t *testing.T) {
	out := newHandlers(&fakeResolver{}, desync.Strategy{}).HandleDNS(context.Background(), dnsQuery(client, dnsSrv, "discord.com", 65))
	if len(out) != 1 || !out[0].Inbound {
		t.Fatalf("out %+v", out)
	}
}

func TestHandleDNS_IPv6Query(t *testing.T) {
	r := &fakeResolver{addrs: []netip.Addr{cfAddr}}
	out := newHandlers(r, desync.Strategy{}).HandleDNS(context.Background(), dnsQuery(client6, dnsSrv6, "discord.com", dnsmsg.TypeA))
	if len(out) != 1 || !out[0].Inbound {
		t.Fatalf("out %+v", out)
	}
	p := mustParse(t, out[0].Data)
	if !p.IPv6 || p.Src != dnsSrv6 || p.Dst != client6 {
		t.Fatalf("bad v6 reply %+v", p)
	}
}

func TestHandleDNS_NonTargetPassThrough(t *testing.T) {
	r := &fakeResolver{}
	raw := dnsQuery(client, dnsSrv, "google.com", dnsmsg.TypeA)
	out := newHandlers(r, desync.Strategy{}).HandleDNS(context.Background(), raw)
	if len(out) != 1 || out[0].Inbound || !bytes.Equal(out[0].Data, raw) || r.calls != 0 {
		t.Fatalf("out %+v calls %d", out, r.calls)
	}
}

func TestHandleDNS_ResolverFails_PassThrough(t *testing.T) {
	raw := dnsQuery(client, dnsSrv, "discord.com", dnsmsg.TypeA)
	out := newHandlers(&fakeResolver{err: errors.New("down")}, desync.Strategy{}).HandleDNS(context.Background(), raw)
	if len(out) != 1 || out[0].Inbound || !bytes.Equal(out[0].Data, raw) {
		t.Fatalf("out %+v", out)
	}
}

func TestHandleDNS_Garbage_PassThrough(t *testing.T) {
	raw := packet.NewUDP(client, dnsSrv, 53000, 53, []byte{1, 2, 3}).Serialize()
	out := newHandlers(&fakeResolver{}, desync.Strategy{}).HandleDNS(context.Background(), raw)
	if len(out) != 1 || !bytes.Equal(out[0].Data, raw) {
		t.Fatalf("out %+v", out)
	}
}

// 10.0.0.2:50000 -> 162.159.128.233:443, PSH|ACK
const v4TCPHex = "4500002e123440008006bb0b0a000002a29f80e9c35001bb000003e8000007d05018faf07294000068656c6c6f21"

func hello(t *testing.T, sni string) []byte {
	raw, _ := hex.DecodeString(v4TCPHex)
	p := mustParse(t, raw)
	p.Payload = tlsparse.FakeClientHello(sni, 517)
	return p.Serialize()
}

func TestHandleTCP_TargetSplit(t *testing.T) {
	s, _ := desync.PresetByName("vodafone")
	if out := newHandlers(&fakeResolver{}, s).HandleTCP(hello(t, "gateway.discord.gg")); len(out) != 2 {
		t.Fatalf("len %d", len(out))
	}
}

func TestHandleTCP_NonTargetUnchanged(t *testing.T) {
	s, _ := desync.PresetByName("fake-split")
	raw := hello(t, "google.com")
	out := newHandlers(&fakeResolver{}, s).HandleTCP(raw)
	if len(out) != 1 || !bytes.Equal(out[0].Data, raw) {
		t.Fatal("non-target modified")
	}
}

func quic(dst netip.Addr) []byte {
	b := make([]byte, 1200)
	b[0] = 0xC3
	return packet.NewUDP(client, dst, 55555, 443, b).Serialize()
}

func TestHandleUDP_QUICToTargetDropped(t *testing.T) {
	if out := newHandlers(&fakeResolver{}, desync.Strategy{}).HandleUDP(quic(netip.MustParseAddr("162.159.130.234"))); out != nil {
		t.Fatalf("expected drop, got %d", len(out))
	}
}

func TestHandleUDP_QUICToOtherPasses(t *testing.T) {
	raw := quic(netip.MustParseAddr("142.250.1.1"))
	out := newHandlers(&fakeResolver{}, desync.Strategy{}).HandleUDP(raw)
	if len(out) != 1 || !bytes.Equal(out[0].Data, raw) {
		t.Fatal("expected pass-through")
	}
}

func TestHandleUDP_VoiceFake(t *testing.T) {
	b := make([]byte, 74)
	copy(b, []byte{0, 1, 0, 0x46})
	raw := packet.NewUDP(client, netip.MustParseAddr("66.22.200.10"), 60000, 50003, b).Serialize()
	s, _ := desync.PresetByName("tt")
	if out := newHandlers(&fakeResolver{}, s).HandleUDP(raw); len(out) != 7 {
		t.Fatalf("len %d", len(out))
	}
}

// helloNoSNI is the first segment of a large ClientHello whose SNI is in
// a later segment (Chromium/Electron with an ML-KEM key share).
func helloNoSNI(t *testing.T, dst netip.Addr) []byte {
	raw, _ := hex.DecodeString(v4TCPHex)
	p := mustParse(t, raw)
	p.Dst = dst
	p.Payload = tlsparse.FakeClientHello("discord.com", 517)[:50]
	return p.Serialize()
}

func TestHandleTCP_SNIInLaterSegment_TargetIP(t *testing.T) {
	s, _ := desync.PresetByName("vodafone")
	if out := newHandlers(&fakeResolver{}, s).HandleTCP(helloNoSNI(t, cfAddr)); len(out) != 2 {
		t.Fatalf("len %d, want desync for target IP", len(out))
	}
}

func TestHandleTCP_SNIInLaterSegment_OtherIP(t *testing.T) {
	s, _ := desync.PresetByName("vodafone")
	raw := helloNoSNI(t, netip.MustParseAddr("142.250.1.1"))
	if out := newHandlers(&fakeResolver{}, s).HandleTCP(raw); len(out) != 1 || !bytes.Equal(out[0].Data, raw) {
		t.Fatal("non-target IP modified")
	}
}
