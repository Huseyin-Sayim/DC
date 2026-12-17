package engine

import (
	"context"
	"sync"

	"dsk/internal/desync"
	"dsk/internal/divert"
)

const (
	filterDNS = "outbound and !loopback and udp.DstPort == 53"
	filterTCP = "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01"
	filterUDP = "outbound and !loopback and !impostor and ((udp.DstPort == 443 and udp.PayloadLength >= 1200) or (udp.DstPort >= 50000 and udp.PayloadLength >= 20))"
)

// packetHandle is the part of *divert.Handle that Run uses.
type packetHandle interface {
	Recv(buf []byte) (int, divert.Address, error)
	Send(pkt []byte, addr divert.Address) error
	ShutdownRecv() error
	Close() error
}

var openHandle = func(filter string) (packetHandle, error) { return divert.Open(filter, 0) }

// Run captures packets until ctx is done. Closing the handles on return
// removes every filter, so traffic flows normally after Run exits.
//
// Shutdown order: cancel in-flight DoH lookups, stop receiving, wait for the
// receive loops and the async DNS goroutines (their pass-through packets
// still go out on the open handle), then close the handles.
func Run(ctx context.Context, h *Handlers) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type channel struct {
		filter string
		handle func(ctx context.Context, raw []byte) []desync.Out
		async  bool // DNS waits on DoH; don't block other queries
	}
	channels := []channel{
		{filterDNS, h.HandleDNS, true},
		{filterTCP, func(_ context.Context, raw []byte) []desync.Out { return h.HandleTCP(raw) }, false},
		{filterUDP, func(_ context.Context, raw []byte) []desync.Out { return h.HandleUDP(raw) }, false},
	}

	var handles []packetHandle
	closeAll := func() {
		for _, d := range handles {
			d.Close()
		}
	}
	for _, c := range channels {
		d, err := openHandle(c.filter)
		if err != nil {
			closeAll()
			return err
		}
		handles = append(handles, d)
	}

	var loops, async sync.WaitGroup
	errc := make(chan error, len(channels))
	for i, c := range channels {
		d := handles[i]
		loops.Add(1)
		go func() {
			defer loops.Done()
			buf := make([]byte, divert.MaxPacketSize)
			for {
				n, addr, err := d.Recv(buf)
				if err != nil {
					if ctx.Err() == nil {
						errc <- err
					}
					return
				}
				raw := append([]byte(nil), buf[:n]...)
				if c.async {
					async.Add(1)
					go func() {
						defer async.Done()
						h.inject(d, addr, raw, c.handle(ctx, raw))
					}()
				} else {
					h.inject(d, addr, raw, c.handle(ctx, raw))
				}
			}
		}()
	}

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	cancel()
	for _, d := range handles {
		d.ShutdownRecv()
	}
	loops.Wait()
	async.Wait()
	closeAll()
	return err
}

func (h *Handlers) inject(d packetHandle, addr divert.Address, raw []byte, outs []desync.Out) {
	for _, o := range outs {
		a := addr
		// A pass-through packet is the captured slice itself: keep the
		// driver's checksum flags (outbound checksums may be offloaded).
		// Everything else was serialized by us with full checksums.
		if !sameSlice(o.Data, raw) {
			a.SetValidChecksums()
		}
		if o.Inbound {
			a.SetOutbound(false)
		}
		if err := d.Send(o.Data, a); err != nil {
			h.log().Warn("send failed", "err", err)
		}
	}
}

func sameSlice(a, b []byte) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}
