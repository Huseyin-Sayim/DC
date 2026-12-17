// Package targets decides which domains and IPs the bypass applies to.
package targets

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

var Discord = []string{
	"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com",
	"discord.dev", "discord.new", "discord.gift", "discordstatus.com", "dis.gd", "discord.co",
}

// Roblox lists only blocked Roblox domains; rbxcdn.com is not blocked.
var Roblox = []string{"roblox.com", "robloxlabs.com"}

// DiscordRange is Discord's Cloudflare range.
var DiscordRange = netip.MustParsePrefix("162.159.128.0/17")

// Set is safe for concurrent use.
type Set struct {
	domains []string
	static  []netip.Prefix

	mu      sync.Mutex
	dynamic map[netip.Addr]time.Time // expiry
	now     func() time.Time
}

func New(domains []string, staticCIDRs []netip.Prefix) *Set {
	return &Set{domains: domains, static: staticCIDRs, dynamic: map[netip.Addr]time.Time{}, now: time.Now}
}

// Default covers Discord and Roblox.
func Default() *Set {
	return New(append(append([]string(nil), Discord...), Roblox...), []netip.Prefix{DiscordRange})
}

// Match reports whether name equals a target domain or is a subdomain of one.
func (s *Set) Match(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for _, d := range s.domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

func (s *Set) AddIPs(addrs []netip.Addr, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp := s.now().Add(ttl)
	for _, a := range addrs {
		s.dynamic[a.Unmap()] = exp
	}
}

// HasIP reports whether a is in a static range or a non-expired dynamic entry.
func (s *Set) HasIP(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.static {
		if p.Contains(a) {
			return true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.dynamic[a]
	if ok && !s.now().Before(exp) {
		delete(s.dynamic, a)
		return false
	}
	return ok
}
