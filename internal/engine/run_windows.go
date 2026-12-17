package engine

import (
	"context"
	"errors"
	"sync"

	"dsk/internal/desync"
	"dsk/internal/divert"
)

const (
	filterDNS = "outbound and !loopback and udp.DstPort == 53"
	filterTCP = "outbound and !loopback and tcp.DstPort == 443 and tcp.PayloadLength > 5 and tcp.Payload[0] == 0x16 and tcp.Payload[5] == 0x01"
	filterUDP = "outbound and !loopback and !impostor and ((udp.DstPort == 443 and udp.PayloadLength >= 1200) or (udp.DstPort >= 50000 and udp.PayloadLength >= 20))"
)

// Run captures packets until ctx is done. Closing the handles on return
// removes every filter, so traffic flows normally after Run exits.
func Run(ctx context.Context, h *Handlers) error {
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

	var handles []*divert.Handle
	closeAll := func() {
		for _, d := range handles {
			d.Close()
		}
	}
	for _, c := range channels {
		d, err := divert.Open(c.filter, 0)
		if err != nil {
			closeAll()
			return err
		}
		handles = append(handles, d)
	}

	var wg sync.WaitGroup
	errc := make(chan error, len(channels))
	for i, c := range channels {
		d := handles[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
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
					go h.inject(d, addr, raw, c.handle(ctx, raw))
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
	closeAll()
	wg.Wait()
	if errors.Is(err, context.Canceled) {
		err = nil
	}
	return err
}

func (h *Handlers) inject(d *divert.Handle, addr divert.Address, raw []byte, outs []desync.Out) {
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
