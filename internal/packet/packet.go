// Package packet parses and rebuilds raw IPv4/IPv6 packets carrying TCP or UDP.
package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ProtoTCP = 6
	ProtoUDP = 17
)

var (
	ErrUnsupported = errors.New("packet: unsupported packet")
	ErrTruncated   = errors.New("packet: truncated packet")
)

// Packet is a parsed IP packet. Exported fields may be modified before
// Serialize; all other IP header fields (ID, TOS, flow label...) are kept.
type Packet struct {
	IPv6             bool
	Src, Dst         netip.Addr
	TTL              uint8 // hop limit for IPv6
	Proto            uint8
	SrcPort, DstPort uint16
	Seq, Ack         uint32 // TCP only
	TCPFlags         uint8  // TCP only
	TCPOptions       []byte // TCP only, without padding requirements enforced
	Payload          []byte

	ipHdr  []byte // original IP header (20+ bytes for IPv4, 40 for IPv6)
	tcpHdr []byte // original fixed 20 byte TCP header
}

// Parse decodes a raw IP packet. Only TCP and UDP are supported; IPv6
// packets with extension headers return ErrUnsupported.
func Parse(b []byte) (*Packet, error) {
	if len(b) < 1 {
		return nil, ErrTruncated
	}
	p := &Packet{}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return nil, ErrTruncated
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:]))
		if ihl < 20 || total < ihl || len(b) < total {
			return nil, ErrTruncated
		}
		p.ipHdr = append([]byte(nil), b[:ihl]...)
		p.TTL = b[8]
		p.Proto = b[9]
		p.Src = netip.AddrFrom4([4]byte(b[12:16]))
		p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
		l4 = b[ihl:total]
	case 6:
		if len(b) < 40 {
			return nil, ErrTruncated
		}
		plen := int(binary.BigEndian.Uint16(b[4:]))
		if len(b) < 40+plen {
			return nil, ErrTruncated
		}
		p.IPv6 = true
		p.ipHdr = append([]byte(nil), b[:40]...)
		p.Proto = b[6]
		p.TTL = b[7]
		p.Src = netip.AddrFrom16([16]byte(b[8:24]))
		p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
		l4 = b[40 : 40+plen]
	default:
		return nil, ErrUnsupported
	}

	switch p.Proto {
	case ProtoTCP:
		if len(l4) < 20 {
			return nil, ErrTruncated
		}
		off := int(l4[12]>>4) * 4
		if off < 20 || len(l4) < off {
			return nil, ErrTruncated
		}
		p.tcpHdr = append([]byte(nil), l4[:20]...)
		p.SrcPort = binary.BigEndian.Uint16(l4[0:])
		p.DstPort = binary.BigEndian.Uint16(l4[2:])
		p.Seq = binary.BigEndian.Uint32(l4[4:])
		p.Ack = binary.BigEndian.Uint32(l4[8:])
		p.TCPFlags = l4[13]
		p.TCPOptions = append([]byte(nil), l4[20:off]...)
		p.Payload = append([]byte(nil), l4[off:]...)
	case ProtoUDP:
		if len(l4) < 8 {
			return nil, ErrTruncated
		}
		ulen := int(binary.BigEndian.Uint16(l4[4:]))
		if ulen < 8 || ulen > len(l4) {
			return nil, ErrTruncated
		}
		p.SrcPort = binary.BigEndian.Uint16(l4[0:])
		p.DstPort = binary.BigEndian.Uint16(l4[2:])
		p.Payload = append([]byte(nil), l4[8:ulen]...)
	default:
		return nil, ErrUnsupported
	}
	return p, nil
}

// NewUDP builds a UDP packet with TTL 64. The IP version follows src.
func NewUDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) *Packet {
	p := &Packet{
		IPv6: !src.Is4(), Src: src, Dst: dst, TTL: 64, Proto: ProtoUDP,
		SrcPort: srcPort, DstPort: dstPort, Payload: append([]byte(nil), payload...),
	}
	if p.IPv6 {
		p.ipHdr = make([]byte, 40)
		p.ipHdr[0] = 0x60
	} else {
		p.ipHdr = make([]byte, 20)
		p.ipHdr[0] = 0x45
	}
	return p
}

// Clone returns a deep copy of p.
func (p *Packet) Clone() *Packet {
	c := *p
	c.TCPOptions = append([]byte(nil), p.TCPOptions...)
	c.Payload = append([]byte(nil), p.Payload...)
	c.ipHdr = append([]byte(nil), p.ipHdr...)
	c.tcpHdr = append([]byte(nil), p.tcpHdr...)
	return &c
}

// Serialize rebuilds the packet, recomputing lengths and checksums.
func (p *Packet) Serialize() []byte { return p.serialize(false) }

// SerializeBadChecksum is Serialize with a deliberately wrong L4 checksum.
func (p *Packet) SerializeBadChecksum() []byte { return p.serialize(true) }

func (p *Packet) serialize(badSum bool) []byte {
	l4 := p.buildL4()
	hdr := append([]byte(nil), p.ipHdr...)
	if p.IPv6 {
		binary.BigEndian.PutUint16(hdr[4:], uint16(len(l4)))
		hdr[6] = p.Proto
		hdr[7] = p.TTL
		s, d := p.Src.As16(), p.Dst.As16()
		copy(hdr[8:], s[:])
		copy(hdr[24:], d[:])
	} else {
		binary.BigEndian.PutUint16(hdr[2:], uint16(len(hdr)+len(l4)))
		hdr[8] = p.TTL
		hdr[9] = p.Proto
		s, d := p.Src.As4(), p.Dst.As4()
		copy(hdr[12:], s[:])
		copy(hdr[16:], d[:])
		hdr[10], hdr[11] = 0, 0
		binary.BigEndian.PutUint16(hdr[10:], checksum(hdr))
	}

	sumOff := 16 // TCP checksum offset
	if p.Proto == ProtoUDP {
		sumOff = 6
	}
	sum := checksum(append(p.pseudoHeader(len(l4)), l4...))
	if p.Proto == ProtoUDP && sum == 0 {
		sum = 0xffff
	}
	if badSum {
		sum ^= 0x5a5a
	}
	binary.BigEndian.PutUint16(l4[sumOff:], sum)
	return append(hdr, l4...)
}

func (p *Packet) buildL4() []byte {
	if p.Proto == ProtoUDP {
		l4 := make([]byte, 8, 8+len(p.Payload))
		binary.BigEndian.PutUint16(l4[0:], p.SrcPort)
		binary.BigEndian.PutUint16(l4[2:], p.DstPort)
		binary.BigEndian.PutUint16(l4[4:], uint16(8+len(p.Payload)))
		return append(l4, p.Payload...)
	}
	h := make([]byte, 20, 20+len(p.TCPOptions)+len(p.Payload))
	copy(h, p.tcpHdr)
	binary.BigEndian.PutUint16(h[0:], p.SrcPort)
	binary.BigEndian.PutUint16(h[2:], p.DstPort)
	binary.BigEndian.PutUint32(h[4:], p.Seq)
	binary.BigEndian.PutUint32(h[8:], p.Ack)
	h[12] = byte((20+len(p.TCPOptions))/4) << 4
	h[13] = p.TCPFlags
	h[16], h[17] = 0, 0
	h = append(h, p.TCPOptions...)
	return append(h, p.Payload...)
}

func (p *Packet) pseudoHeader(l4Len int) []byte {
	if p.IPv6 {
		b := make([]byte, 40)
		s, d := p.Src.As16(), p.Dst.As16()
		copy(b[0:], s[:])
		copy(b[16:], d[:])
		binary.BigEndian.PutUint32(b[32:], uint32(l4Len))
		b[39] = p.Proto
		return b
	}
	b := make([]byte, 12)
	s, d := p.Src.As4(), p.Dst.As4()
	copy(b[0:], s[:])
	copy(b[4:], d[:])
	b[9] = p.Proto
	binary.BigEndian.PutUint16(b[10:], uint16(l4Len))
	return b
}
