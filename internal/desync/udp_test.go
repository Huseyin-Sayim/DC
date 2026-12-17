package desync

import (
	"bytes"
	"net/netip"
	"testing"

	"dsk/internal/packet"
)

func ipDiscovery() []byte {
	b := make([]byte, 74)
	copy(b, []byte{0x00, 0x01, 0x00, 0x46, 0x12, 0x34, 0x56, 0x78})
	return b
}

func TestIsDiscordIPDiscovery(t *testing.T) {
	if !IsDiscordIPDiscovery(ipDiscovery()) {
		t.Fatal("not detected")
	}
	if IsDiscordIPDiscovery(ipDiscovery()[:73]) {
		t.Fatal("73 bytes detected")
	}
}

func TestIsSTUN(t *testing.T) {
	req := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	if !IsSTUN(req) {
		t.Fatal("not detected")
	}
	req[7] = 0x43
	if IsSTUN(req) {
		t.Fatal("bad cookie detected")
	}
}

func TestIsQUICInitial(t *testing.T) {
	b := make([]byte, 1200)
	b[0] = 0xC3
	if !IsQUICInitial(b) {
		t.Fatal("not detected")
	}
	b[0] = 0x43
	if IsQUICInitial(b) {
		t.Fatal("short header detected")
	}
	if IsQUICInitial(make([]byte, 100)) {
		t.Fatal("short packet detected")
	}
}

func voicePacket() *packet.Packet {
	return packet.NewUDP(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("66.22.200.10"), 60000, 50003, ipDiscovery())
}

func TestApplyVoice(t *testing.T) {
	p := voicePacket()
	out := ApplyVoice(p, Strategy{VoiceFake: true, VoiceTTL: 4, Repeats: 6})
	if len(out) != 7 {
		t.Fatalf("len %d", len(out))
	}
	for _, o := range out[:6] {
		f, err := packet.Parse(o.Data)
		if err != nil || f.TTL != 4 || !bytes.Equal(f.Payload, make([]byte, 74)) || o.Inbound {
			t.Fatalf("bad fake %v %+v", err, f)
		}
	}
	if !bytes.Equal(out[6].Data, p.Serialize()) {
		t.Fatal("original changed")
	}
}

func TestApplyVoice_Disabled(t *testing.T) {
	p := voicePacket()
	out := ApplyVoice(p, Strategy{Repeats: 6})
	if len(out) != 1 || !bytes.Equal(out[0].Data, p.Serialize()) {
		t.Fatal("expected original only")
	}
}
