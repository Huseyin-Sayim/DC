package doh

import (
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dsk/internal/dnsmsg"
)

var live = flag.Bool("live", false, "run tests against real DoH servers")

// dohServer answers every A query with addr and counts requests.
func dohServer(t *testing.T, addr string, count *atomic.Int32) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Errorf("bad request %s %q", r.Method, r.Header.Get("Content-Type"))
			http.Error(w, "bad", 400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		q, err := dnsmsg.ParseQuery(body)
		if err != nil {
			http.Error(w, "bad", 400)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dnsmsg.BuildResponse(q, []netip.Addr{netip.MustParseAddr(addr)}, 300))
	}))
}

func newTestClient(srv *httptest.Server, urls ...string) *Client {
	c := New(urls)
	c.HTTP = srv.Client()
	return c
}

func TestResolve_UsesPOSTDnsMessage(t *testing.T) {
	var n atomic.Int32
	srv := dohServer(t, "162.159.128.233", &n)
	defer srv.Close()
	addrs, ttl, err := newTestClient(srv, srv.URL+"/dns-query").Resolve(context.Background(), "discord.com", dnsmsg.TypeA)
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("162.159.128.233") || ttl != 300 {
		t.Fatalf("got %v %d %v", addrs, ttl, err)
	}
}

func TestResolve_FallsBackToSecondServer(t *testing.T) {
	var n atomic.Int32
	srv := dohServer(t, "1.2.3.4", &n)
	defer srv.Close()
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	c := New([]string{bad.URL, srv.URL})
	c.HTTP = srv.Client() // both test servers share the same test CA
	addrs, _, err := c.Resolve(context.Background(), "discord.com", dnsmsg.TypeA)
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("got %v %v", addrs, err)
	}
}

func TestResolve_AllFail(t *testing.T) {
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 500) }))
	defer bad.Close()
	if _, _, err := newTestClient(bad, bad.URL, bad.URL).Resolve(context.Background(), "discord.com", dnsmsg.TypeA); err == nil {
		t.Fatal("expected error")
	}
}

func TestResolve_Cache(t *testing.T) {
	var n atomic.Int32
	srv := dohServer(t, "1.2.3.4", &n)
	defer srv.Close()
	c := newTestClient(srv, srv.URL)
	for i := 0; i < 2; i++ {
		if _, _, err := c.Resolve(context.Background(), "Discord.com", dnsmsg.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("requests = %d, want 1", n.Load())
	}
}

func TestLive(t *testing.T) {
	if !*live {
		t.Skip("use -live")
	}
	addrs, _, err := New(DefaultServers).Resolve(context.Background(), "discord.com", dnsmsg.TypeA)
	if err != nil || len(addrs) == 0 || !strings.HasPrefix(addrs[0].String(), "162.159.") {
		t.Fatalf("got %v %v", addrs, err)
	}
	t.Log(addrs)
}

func TestResolve_SlowServerSkippedQuickly(t *testing.T) {
	var n atomic.Int32
	good := dohServer(t, "1.2.3.4", &n)
	defer good.Close()
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer slow.Close()
	c := newTestClient(good, slow.URL, good.URL)
	c.PerServerTimeout = 200 * time.Millisecond
	start := time.Now()
	addrs, _, err := c.Resolve(context.Background(), "discord.com", dnsmsg.TypeA)
	if err != nil || len(addrs) != 1 || time.Since(start) > time.Second {
		t.Fatalf("got %v %v after %v", addrs, err, time.Since(start))
	}
}

func TestResolve_PrefersLastGoodServer(t *testing.T) {
	var n atomic.Int32
	good := dohServer(t, "1.2.3.4", &n)
	defer good.Close()
	var badHits atomic.Int32
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { badHits.Add(1); http.Error(w, "x", 500) }))
	defer bad.Close()
	c := newTestClient(good, bad.URL, good.URL)
	for _, name := range []string{"a.discord.com", "b.discord.com"} {
		if _, _, err := c.Resolve(context.Background(), name, dnsmsg.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if badHits.Load() != 1 {
		t.Fatalf("bad server hit %d times, want 1", badHits.Load())
	}
}

func TestResolve_FailureCached(t *testing.T) {
	var hits atomic.Int32
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.Error(w, "x", 500) }))
	defer bad.Close()
	c := newTestClient(bad, bad.URL)
	for i := 0; i < 2; i++ {
		if _, _, err := c.Resolve(context.Background(), "discord.com", dnsmsg.TypeA); err == nil {
			t.Fatal("expected error")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
}
