package desync

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"testing"

	"dsk/internal/packet"
	"dsk/internal/tlsparse"
)

// 10.0.0.2:50000 -> 162.159.128.233:443, PSH|ACK, seq 1000, TTL 128
const v4TCPHex = "4500002e123440008006bb0b0a000002a29f80e9c35001bb000003e8000007d05018faf07294000068656c6c6f21"

// captureClientHello returns the first TLS record a Go client sends for sni.
func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c, s := net.Pipe()
	go func() { _ = tls.Client(c, &tls.Config{ServerName: sni}).Handshake() }()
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

// helloPacket returns a TCP packet carrying a ClientHello for sni.
func helloPacket(t *testing.T, sni string) *packet.Packet {
	t.Helper()
	raw, _ := hex.DecodeString(v4TCPHex)
	p, err := packet.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p.Payload = captureClientHello(t, sni)
	return p
}

func preset(t *testing.T, name string) Strategy {
	t.Helper()
	s, ok := PresetByName(name)
	if !ok {
		t.Fatalf("preset %q missing", name)
	}
	return s
}

func parseOut(t *testing.T, o Out) *packet.Packet {
	t.Helper()
	p, err := packet.Parse(o.Data)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApplyTCP_Split2(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, preset(t, "vodafone"))
	if len(out) != 2 {
		t.Fatalf("len %d", len(out))
	}
	a, b := parseOut(t, out[0]), parseOut(t, out[1])
	if len(a.Payload) != 2 || a.Seq != p.Seq || !bytes.Equal(b.Payload, p.Payload[2:]) || b.Seq != p.Seq+2 {
		t.Fatalf("bad split: a.seq %d len %d, b.seq %d", a.Seq, len(a.Payload), b.Seq)
	}
	if out[0].Inbound || out[1].Inbound {
		t.Fatal("must be outbound")
	}
}

func TestApplyTCP_Disorder(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, preset(t, "nofake"))
	if len(out) != 2 || parseOut(t, out[0]).Seq != p.Seq+2 || parseOut(t, out[1]).Seq != p.Seq {
		t.Fatal("bad disorder")
	}
}

func TestApplyTCP_FakeTTL(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, preset(t, "tt"))
	if len(out) != 2 {
		t.Fatalf("len %d", len(out))
	}
	f := parseOut(t, out[0])
	if name, _, _ := tlsparse.SNI(f.Payload); f.TTL != 4 || name != "www.google.com" || f.Seq != p.Seq {
		t.Fatalf("bad fake: ttl %d sni %q seq %d", f.TTL, name, f.Seq)
	}
	if !bytes.Equal(out[1].Data, p.Serialize()) {
		t.Fatal("original changed")
	}
}

func TestApplyTCP_FakeBadsum(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, preset(t, "badsum-split"))
	if len(out) != 3 {
		t.Fatalf("len %d", len(out))
	}
	f := parseOut(t, out[0])
	if bytes.Equal(out[0].Data, f.Serialize()) {
		t.Fatal("fake checksum should be invalid")
	}
	for _, o := range out[1:] {
		if !bytes.Equal(o.Data, parseOut(t, o).Serialize()) {
			t.Fatal("segment checksum invalid")
		}
	}
}

func TestApplyTCP_FakeMD5Sig(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, preset(t, "superonline"))
	f := parseOut(t, out[0])
	if !bytes.Contains(f.TCPOptions, []byte{0x13, 0x12}) || len(f.TCPOptions)%4 != 0 {
		t.Fatalf("options %x", f.TCPOptions)
	}
	ihl := int(out[0].Data[0]&0x0f) * 4
	if off := int(out[0].Data[ihl+12]>>4) * 4; off != 20+len(f.TCPOptions) {
		t.Fatalf("data offset %d", off)
	}
	if len(parseOut(t, out[1]).TCPOptions) != 0 {
		t.Fatal("original must not get md5 option")
	}
}

func TestApplyTCP_SNISplit(t *testing.T) {
	p := helloPacket(t, "discord.com")
	_, off, _ := tlsparse.SNI(p.Payload)
	out := ApplyTCP(p, preset(t, "sni-split"))
	if len(out) != 2 {
		t.Fatalf("len %d", len(out))
	}
	if n := len(parseOut(t, out[0]).Payload); n <= off || n >= off+len("discord.com") {
		t.Fatalf("split at %d, sni at %d", n, off)
	}
}

func TestApplyTCP_SplitBeyondPayload(t *testing.T) {
	p := helloPacket(t, "discord.com")
	out := ApplyTCP(p, Strategy{Split: 5000})
	if len(out) != 1 || !bytes.Equal(out[0].Data, p.Serialize()) {
		t.Fatal("expected original only")
	}
}

func TestPresets_Names(t *testing.T) {
	want := []string{"tt", "tt-alt", "superonline", "vodafone", "nofake", "fake-split", "badsum-split", "sni-split"}
	if len(Presets) != len(want) {
		t.Fatalf("len %d", len(Presets))
	}
	for i, s := range Presets {
		if s.Name != want[i] || !s.VoiceFake || s.VoiceTTL != 4 || s.Repeats != 6 {
			t.Errorf("preset %d: %+v", i, s)
		}
	}
}
