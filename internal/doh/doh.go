// Package doh is a DNS-over-HTTPS (RFC 8484) client with a small TTL cache.
package doh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dsk/internal/dnsmsg"
)

// DefaultServers are addressed by IP so no DNS lookup is needed to reach them.
var DefaultServers = []string{"https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query", "https://8.8.8.8/dns-query"}

const (
	minTTL = 60
	maxTTL = 3600

	// failTTL: after every server failed for a name, answer "fail" at once
	// so DNS queries pass through before the client gives up waiting.
	failTTL = 30 * time.Second
)

type Resolver interface {
	Resolve(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error)
}

type Client struct {
	Servers          []string
	HTTP             *http.Client
	PerServerTimeout time.Duration

	mu        sync.Mutex
	cache     map[cacheKey]cacheEntry
	failUntil map[cacheKey]time.Time
	preferred int // index of the last server that answered
}

type cacheKey struct {
	name  string
	qtype uint16
}

type cacheEntry struct {
	addrs []netip.Addr
	ttl   uint32
	exp   time.Time
}

func New(servers []string) *Client {
	return &Client{
		Servers:          servers,
		HTTP:             &http.Client{},
		PerServerTimeout: 2 * time.Second,
		cache:            map[cacheKey]cacheEntry{},
		failUntil:        map[cacheKey]time.Time{},
	}
}

// Resolve tries the last working server first, then the others, each with
// PerServerTimeout, and returns the first successful answer.
func (c *Client) Resolve(ctx context.Context, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	key := cacheKey{strings.ToLower(strings.TrimSuffix(name, ".")), qtype}
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && time.Now().Before(e.exp) {
		c.mu.Unlock()
		return e.addrs, e.ttl, nil
	}
	if until, ok := c.failUntil[key]; ok && time.Now().Before(until) {
		c.mu.Unlock()
		return nil, 0, errors.New("doh: recently failed")
	}
	first := c.preferred
	c.mu.Unlock()

	err := errors.New("doh: no servers")
	for i := range c.Servers {
		idx := (first + i) % len(c.Servers)
		var addrs []netip.Addr
		var ttl uint32
		qctx, cancel := context.WithTimeout(ctx, c.PerServerTimeout)
		addrs, ttl, err = c.query(qctx, c.Servers[idx], key.name, qtype)
		cancel()
		if err != nil {
			continue
		}
		ttl = min(max(ttl, minTTL), maxTTL)
		c.mu.Lock()
		c.cache[key] = cacheEntry{addrs, ttl, time.Now().Add(time.Duration(ttl) * time.Second)}
		delete(c.failUntil, key)
		c.preferred = idx
		c.mu.Unlock()
		return addrs, ttl, nil
	}
	if ctx.Err() == nil { // don't cache failures caused by shutdown
		c.mu.Lock()
		c.failUntil[key] = time.Now().Add(failTTL)
		c.mu.Unlock()
	}
	return nil, 0, err
}

func (c *Client) query(ctx context.Context, url, name string, qtype uint16) ([]netip.Addr, uint32, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(dnsmsg.BuildQuery(0, name, qtype)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("doh: %s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, 0, err
	}
	addrs, ttl, rcode, err := dnsmsg.ParseAnswers(body, qtype)
	if err != nil {
		return nil, 0, err
	}
	if rcode != 0 {
		return nil, 0, fmt.Errorf("doh: %s: rcode %d", url, rcode)
	}
	return addrs, ttl, nil
}
