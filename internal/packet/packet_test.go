package packet

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
)

// 10.0.0.2:50000 -> 162.159.128.233:443, PSH|ACK, seq 1000, ack 2000, payload "hello!"
const v4TCPHex = "4500002e123440008006bb0b0a000002a29f80e9c35001bb000003e8000007d05018faf07294000068656c6c6f21"

// [fe80::1]:53000 -> [2001:4860:4860::8888]:53, 12 byte payload
const v6UDPHex = "6000000000141140fe80000000000000000000000000000120014860486000000000000000008888cf08003500144beeabcd01000001000000000000"

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sum16 is an independent RFC 1071 implementation used only by tests.
func sum16(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// verifyIPv4L4 reports whether both the IPv4 header checksum and the
// L4 checksum (with pseudo header) of an IPv4 packet are valid.
func verifyIPv4L4(b []byte) bool {
	ihl := int(b[0]&0x0f) * 4
	if sum16(b[:ihl]) != 0 {
		return false
	}
	l4 := b[ihl:]
	pseudo := make([]byte, 12)
	copy(pseudo, b[12:20])
	pseudo[9] = b[9]
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(l4)))
	return sum16(append(pseudo, l4...)) == 0
}

func TestParseSerialize_RoundTripIPv4TCP(t *testing.T) {
	raw := mustHex(t, v4TCPHex)
	p, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if p.IPv6 || p.Proto != 6 || p.SrcPort != 50000 || p.DstPort != 443 || p.Seq != 1000 || p.Ack != 2000 || p.TCPFlags != 0x18 || p.TTL != 128 {
		t.Fatalf("bad fields: %+v", p)
	}
	if p.Src != netip.MustParseAddr("10.0.0.2") || p.Dst != netip.MustParseAddr("162.159.128.233") {
		t.Fatalf("bad addrs: %v %v", p.Src, p.Dst)
	}
	if string(p.Payload) != "hello!" {
		t.Fatalf("payload %q", p.Payload)
	}
	if out := p.Serialize(); !bytes.Equal(out, raw) {
		t.Fatalf("round trip mismatch\n got %x\nwant %x", out, raw)
	}
}

func TestParseSerialize_RoundTripIPv6UDP(t *testing.T) {
	raw := mustHex(t, v6UDPHex)
	p, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.IPv6 || p.Proto != 17 || p.SrcPort != 53000 || p.DstPort != 53 || p.TTL != 64 || len(p.Payload) != 12 {
		t.Fatalf("bad fields: %+v", p)
	}
	if out := p.Serialize(); !bytes.Equal(out, raw) {
		t.Fatalf("round trip mismatch\n got %x\nwant %x", out, raw)
	}
}

func TestSerialize_RecomputesChecksumAfterPayloadChange(t *testing.T) {
	p, err := Parse(mustHex(t, v4TCPHex))
	if err != nil {
		t.Fatal(err)
	}
	p.Payload = p.Payload[:2]
	p.Seq = 1002
	p.TTL = 4
	out := p.Serialize()
	if got := binary.BigEndian.Uint16(out[2:]); got != 20+20+2 {
		t.Fatalf("total length %d", got)
	}
	if len(out) != 42 || out[8] != 4 || binary.BigEndian.Uint32(out[24:]) != 1002 {
		t.Fatalf("bad serialize: %x", out)
	}
	if !verifyIPv4L4(out) {
		t.Fatal("checksum invalid")
	}
}

func TestSerializeBadChecksum_Differs(t *testing.T) {
	p, err := Parse(mustHex(t, v4TCPHex))
	if err != nil {
		t.Fatal(err)
	}
	bad := p.SerializeBadChecksum()
	if verifyIPv4L4(bad) {
		t.Fatal("checksum should be invalid")
	}
	if sum16(bad[:20]) != 0 {
		t.Fatal("ip header checksum should stay valid")
	}
}

func TestParse_IPv6ExtensionHeader_Unsupported(t *testing.T) {
	raw := mustHex(t, v6UDPHex)
	raw[6] = 0 // next header: hop-by-hop
	if _, err := Parse(raw); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v", err)
	}
}

func TestParse_Truncated(t *testing.T) {
	raw := mustHex(t, v4TCPHex)
	for _, n := range []int{0, 10, 20, 30} {
		if _, err := Parse(raw[:n]); err == nil {
			t.Fatalf("len %d: expected error", n)
		}
	}
}

func TestNewUDP(t *testing.T) {
	p := NewUDP(netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.2"), 53, 5000, []byte("abc"))
	out := p.Serialize()
	if len(out) != 31 || out[8] != 64 || !verifyIPv4L4(out) {
		t.Fatalf("bad packet %x", out)
	}
	q, err := Parse(out)
	if err != nil || q.SrcPort != 53 || q.DstPort != 5000 || string(q.Payload) != "abc" {
		t.Fatalf("reparse: %v %+v", err, q)
	}
	p6 := NewUDP(netip.MustParseAddr("::1"), netip.MustParseAddr("fe80::1"), 53, 5000, nil)
	if out := p6.Serialize(); len(out) != 48 || out[0]>>4 != 6 {
		t.Fatalf("bad v6 packet %x", out)
	}
}
