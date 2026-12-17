package targets

import (
	"net/netip"
	"testing"
	"time"
)

func TestMatch(t *testing.T) {
	s := Default()
	for _, n := range []string{"discord.com", "cdn.discordapp.com", "www.roblox.com", "dis.gd"} {
		if !s.Match(n) {
			t.Errorf("%s should match", n)
		}
	}
	for _, n := range []string{"notdiscord.com", "rbxcdn.com", "google.com", "", "com"} {
		if s.Match(n) {
			t.Errorf("%s should not match", n)
		}
	}
}

func TestMatch_CaseInsensitive(t *testing.T) {
	s := Default()
	for _, n := range []string{"DISCORD.COM", "gateway.Discord.gg."} {
		if !s.Match(n) {
			t.Errorf("%s should match", n)
		}
	}
}

func TestHasIP_Static(t *testing.T) {
	s := Default()
	if !s.HasIP(netip.MustParseAddr("162.159.130.234")) {
		t.Error("static range miss")
	}
	if s.HasIP(netip.MustParseAddr("162.159.0.1")) {
		t.Error("outside range matched")
	}
}

func TestHasIP_DynamicExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(Roblox, nil)
	s.now = func() time.Time { return now }
	ip := netip.MustParseAddr("128.116.1.1")
	s.AddIPs([]netip.Addr{ip}, 50*time.Millisecond)
	if !s.HasIP(ip) {
		t.Fatal("dynamic ip missing")
	}
	now = now.Add(100 * time.Millisecond)
	if s.HasIP(ip) {
		t.Fatal("dynamic ip should expire")
	}
}
