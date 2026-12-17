// Package dnsmsg parses DNS queries and builds DNS responses (RFC 1035 wire format).
package dnsmsg

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	TypeA     = 1
	TypeCNAME = 5
	TypeAAAA  = 28
	ClassIN   = 1
)

var ErrFormat = errors.New("dnsmsg: malformed message")

type Question struct {
	Name        string // lower case, no trailing dot
	Type, Class uint16
}

type Message struct {
	ID        uint16
	Flags     uint16
	Questions []Question
	raw       []byte // header + question section, echoed in responses
}

// ParseQuery parses a query (QR=0) with exactly one question.
func ParseQuery(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, ErrFormat
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&0x8000 != 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return nil, ErrFormat
	}
	name, off, err := readName(b, 12)
	if err != nil || off+4 > len(b) {
		return nil, ErrFormat
	}
	q := Question{Name: name, Type: binary.BigEndian.Uint16(b[off:]), Class: binary.BigEndian.Uint16(b[off+2:])}
	return &Message{
		ID:        binary.BigEndian.Uint16(b),
		Flags:     flags,
		Questions: []Question{q},
		raw:       append([]byte(nil), b[:off+4]...),
	}, nil
}

// BuildQuery builds a recursive query for name.
func BuildQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, qtype), ClassIN)
}

// BuildResponse answers q with one record per address.
func BuildResponse(q *Message, addrs []netip.Addr, ttl uint32) []byte {
	b := append([]byte(nil), q.raw...)
	binary.BigEndian.PutUint16(b[2:], 0x8000|q.Flags&0x0100|0x0080) // QR, RD copied, RA, RCODE 0
	binary.BigEndian.PutUint16(b[6:], uint16(len(addrs)))
	binary.BigEndian.PutUint16(b[8:], 0)
	binary.BigEndian.PutUint16(b[10:], 0)
	for _, a := range addrs {
		typ, data := uint16(TypeA), a.AsSlice()
		if a.Is6() && !a.Is4In6() {
			typ = TypeAAAA
		}
		b = append(b, 0xC0, 0x0C)
		b = binary.BigEndian.AppendUint16(b, typ)
		b = binary.BigEndian.AppendUint16(b, ClassIN)
		b = binary.BigEndian.AppendUint32(b, ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
		b = append(b, data...)
	}
	return b
}

// ParseAnswers extracts qtype (A or AAAA) records from a response.
// ttl is the minimum TTL of the returned records.
func ParseAnswers(b []byte, qtype uint16) (addrs []netip.Addr, ttl uint32, rcode int, err error) {
	if len(b) < 12 {
		return nil, 0, 0, ErrFormat
	}
	rcode = int(b[3] & 0x0f)
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		if _, off, err = readName(b, off); err != nil || off+4 > len(b) {
			return nil, 0, rcode, ErrFormat
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if _, off, err = readName(b, off); err != nil || off+10 > len(b) {
			return nil, 0, rcode, ErrFormat
		}
		typ := binary.BigEndian.Uint16(b[off:])
		rttl := binary.BigEndian.Uint32(b[off+4:])
		rdlen := int(binary.BigEndian.Uint16(b[off+8:]))
		off += 10
		if off+rdlen > len(b) {
			return nil, 0, rcode, ErrFormat
		}
		data := b[off : off+rdlen]
		off += rdlen
		if typ != qtype || (typ == TypeA && rdlen != 4) || (typ == TypeAAAA && rdlen != 16) {
			continue
		}
		a, _ := netip.AddrFromSlice(data)
		addrs = append(addrs, a)
		if len(addrs) == 1 || rttl < ttl {
			ttl = rttl
		}
	}
	return addrs, ttl, rcode, nil
}

// readName decodes a (possibly compressed) name at off and returns the
// offset just past it in the original message.
func readName(b []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; ; {
		if off >= len(b) {
			return "", 0, ErrFormat
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(b) {
				return "", 0, ErrFormat
			}
			if jumps++; jumps > 16 {
				return "", 0, ErrFormat
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3FFF)
		case l&0xC0 != 0:
			return "", 0, ErrFormat
		default:
			if off+1+l > len(b) {
				return "", 0, ErrFormat
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}
