package dnsmsg

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

func TestParseQuery_A(t *testing.T) {
	q, err := ParseQuery(BuildQuery(0x1234, "Discord.com", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if q.ID != 0x1234 || len(q.Questions) != 1 {
		t.Fatalf("bad msg %+v", q)
	}
	if got := q.Questions[0]; got.Name != "discord.com" || got.Type != TypeA || got.Class != 1 {
		t.Fatalf("bad question %+v", got)
	}
}

func TestParseQuery_RejectsResponse(t *testing.T) {
	b := BuildQuery(1, "discord.com", TypeA)
	b[2] |= 0x80
	if _, err := ParseQuery(b); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseQuery_CompressionLoop(t *testing.T) {
	b := make([]byte, 12, 32)
	binary.BigEndian.PutUint16(b[4:], 1) // QDCOUNT
	b = append(b, 0xC0, 12, 0, 1, 0, 1)  // name: pointer to itself
	if _, err := ParseQuery(b); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseQuery_Truncated(t *testing.T) {
	b := BuildQuery(1, "discord.com", TypeA)
	for n := 0; n < len(b); n++ {
		if _, err := ParseQuery(b[:n]); err == nil {
			t.Fatalf("len %d: expected error", n)
		}
	}
}

func TestBuildResponse_RoundTrip(t *testing.T) {
	q, err := ParseQuery(BuildQuery(7, "discord.com", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("162.159.128.233"), netip.MustParseAddr("162.159.135.232")}
	r := BuildResponse(q, want, 300)
	if binary.BigEndian.Uint16(r[0:]) != 7 {
		t.Fatal("id not echoed")
	}
	if r[2]&0x80 == 0 || r[2]&0x01 == 0 || r[3]&0x80 == 0 {
		t.Fatalf("flags %02x%02x", r[2], r[3])
	}
	addrs, ttl, rcode, err := ParseAnswers(r, TypeA)
	if err != nil || rcode != 0 || ttl != 300 || !slices.Equal(addrs, want) {
		t.Fatalf("got %v %d %d %v", addrs, ttl, rcode, err)
	}
}

func TestBuildResponse_EmptyAAAA(t *testing.T) {
	q, _ := ParseQuery(BuildQuery(9, "discord.com", TypeAAAA))
	r := BuildResponse(q, nil, 60)
	if binary.BigEndian.Uint16(r[6:]) != 0 || r[3]&0x0f != 0 {
		t.Fatalf("ancount/rcode wrong: %x", r[:12])
	}
	addrs, _, rcode, err := ParseAnswers(r, TypeAAAA)
	if err != nil || rcode != 0 || len(addrs) != 0 {
		t.Fatalf("got %v %d %v", addrs, rcode, err)
	}
}

func TestParseAnswers_SkipsCNAME(t *testing.T) {
	// response: question discord.com A; answers: CNAME (ttl 100) + A 1.2.3.4 (ttl 50)
	b := BuildQuery(5, "discord.com", TypeA)
	b[2] |= 0x80
	binary.BigEndian.PutUint16(b[6:], 2)
	cname := []byte{3, 'x', 'y', 'z', 0}
	b = append(b, 0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 100, 0, byte(len(cname)))
	b = append(b, cname...)
	b = append(b, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 50, 0, 4, 1, 2, 3, 4)
	addrs, ttl, _, err := ParseAnswers(b, TypeA)
	if err != nil || ttl != 50 || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("1.2.3.4")}) {
		t.Fatalf("got %v %d %v", addrs, ttl, err)
	}
}

func TestParseAnswers_RCode(t *testing.T) {
	b := BuildQuery(5, "nx.invalid", TypeA)
	b[2] |= 0x80
	b[3] |= 3
	_, _, rcode, err := ParseAnswers(b, TypeA)
	if err != nil || rcode != 3 {
		t.Fatalf("rcode %d err %v", rcode, err)
	}
}
