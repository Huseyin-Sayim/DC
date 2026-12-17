package engine

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"dsk/internal/desync"
	"dsk/internal/divert"
	"dsk/internal/dnsmsg"
	"dsk/internal/targets"
)

// fakeHandle delivers queued packets, then blocks in Recv until ShutdownRecv.
type fakeHandle struct {
	t        *testing.T
	queue    chan []byte
	shutdown chan struct{}
	once     sync.Once

	mu     sync.Mutex
	closed bool
	sent   [][]byte
}

func newFakeHandle(t *testing.T, pkts ...[]byte) *fakeHandle {
	h := &fakeHandle{t: t, queue: make(chan []byte, len(pkts)), shutdown: make(chan struct{})}
	for _, p := range pkts {
		h.queue <- p
	}
	return h
}

func (h *fakeHandle) Recv(buf []byte) (int, divert.Address, error) {
	select {
	case p := <-h.queue:
		return copy(buf, p), divert.Address{}, nil
	case <-h.shutdown:
		return 0, divert.Address{}, errors.New("shutdown")
	}
}

func (h *fakeHandle) Send(pkt []byte, _ divert.Address) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		h.t.Error("Send after Close")
	}
	h.sent = append(h.sent, append([]byte(nil), pkt...))
	return nil
}

func (h *fakeHandle) ShutdownRecv() error { h.once.Do(func() { close(h.shutdown) }); return nil }

func (h *fakeHandle) Close() error {
	h.ShutdownRecv()
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	return nil
}

// blockingResolver blocks until ctx is cancelled.
type blockingResolver struct{ entered chan struct{} }

func (b blockingResolver) Resolve(ctx context.Context, _ string, _ uint16) ([]netip.Addr, uint32, error) {
	close(b.entered)
	<-ctx.Done()
	return nil, 0, ctx.Err()
}

func TestRun_ShutdownWaitsForInFlightDNS(t *testing.T) {
	query := dnsQuery(client, dnsSrv, "discord.com", dnsmsg.TypeA)
	dnsH := newFakeHandle(t, query)
	all := []*fakeHandle{dnsH, newFakeHandle(t), newFakeHandle(t)}
	old := openHandle
	defer func() { openHandle = old }()
	i := 0
	openHandle = func(string) (packetHandle, error) { h := all[i]; i++; return h, nil }

	r := blockingResolver{entered: make(chan struct{})}
	h := &Handlers{Targets: targets.Default(), Resolver: r, Strategy: desync.Strategy{}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- Run(ctx, h) }()

	<-r.entered
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
	if len(dnsH.sent) != 1 || !bytes.Equal(dnsH.sent[0], query) {
		t.Fatalf("in-flight query not passed through before close: %d sends", len(dnsH.sent))
	}
	for _, fh := range all {
		if !fh.closed {
			t.Fatal("handle not closed")
		}
	}
}
