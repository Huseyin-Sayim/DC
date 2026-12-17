// Package desync rewrites outgoing packets so DPI cannot read or act on them.
package desync

import (
	"dsk/internal/packet"
	"dsk/internal/tlsparse"
)

// Out is a packet to inject, with checksums already computed.
type Out struct {
	Data    []byte // full IP packet
	Inbound bool   // true: inject as if received by this machine
}

type Strategy struct {
	Name      string
	Fake      bool
	Fooling   string // "ttl" | "badsum" | "md5sig"
	TTL       uint8
	Split     int
	SplitSNI  bool
	Disorder  bool
	VoiceFake bool
	VoiceTTL  uint8
	Repeats   int
}

const fakeSNI = "www.google.com"

// ApplyTCP rewrites an outgoing TCP packet carrying a ClientHello.
func ApplyTCP(p *packet.Packet, s Strategy) []Out {
	var out []Out
	if s.Fake {
		out = append(out, Out{Data: fakeTCP(p, s)})
	}

	n := s.Split
	if s.SplitSNI {
		if name, off, ok := tlsparse.SNI(p.Payload); ok {
			n = off + len(name)/2
		}
	}
	if n <= 0 || n >= len(p.Payload) {
		return append(out, Out{Data: p.Serialize()})
	}
	first, second := p.Clone(), p.Clone()
	first.Payload = p.Payload[:n]
	second.Payload = p.Payload[n:]
	second.Seq = p.Seq + uint32(n)
	segs := []Out{{Data: first.Serialize()}, {Data: second.Serialize()}}
	if s.Disorder {
		segs[0], segs[1] = segs[1], segs[0]
	}
	return append(out, segs...)
}

// fakeTCP builds a decoy ClientHello with the same sequence number that the
// server will discard but DPI may accept.
func fakeTCP(p *packet.Packet, s Strategy) []byte {
	f := p.Clone()
	f.Payload = tlsparse.FakeClientHello(fakeSNI, len(p.Payload))
	switch s.Fooling {
	case "badsum":
		return f.SerializeBadChecksum()
	case "md5sig":
		opt := append([]byte{0x13, 0x12}, make([]byte, 16)...) // kind 19, len 18, zero digest
		f.TCPOptions = append(f.TCPOptions, opt...)
		for len(f.TCPOptions)%4 != 0 { // NOP padding to 4 byte boundary
			f.TCPOptions = append(f.TCPOptions, 0x01)
		}
	default: // "ttl"
		f.TTL = s.TTL
	}
	return f.Serialize()
}
