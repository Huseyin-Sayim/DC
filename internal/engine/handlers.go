// Package engine wires packet capture to DNS fixing and DPI desync.
package engine

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"dsk/internal/desync"
	"dsk/internal/dnsmsg"
	"dsk/internal/doh"
	"dsk/internal/packet"
	"dsk/internal/targets"
	"dsk/internal/tlsparse"
)

// Handlers are pure packet handlers: raw packet in, packets to inject out.
// An empty (nil) result drops the packet.
type Handlers struct {
	Targets  *targets.Set
	Resolver doh.Resolver
	Strategy desync.Strategy
	Log      *slog.Logger
}

const emptyAnswerTTL = 60

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

func pass(raw []byte) []desync.Out { return []desync.Out{{Data: raw}} }

// HandleDNS answers target A queries from DoH and target non-A queries with
// an empty answer. Everything else, and every failure, passes through.
func (h *Handlers) HandleDNS(ctx context.Context, raw []byte) []desync.Out {
	p, err := packet.Parse(raw)
	if err != nil || p.Proto != packet.ProtoUDP {
		return pass(raw)
	}
	q, err := dnsmsg.ParseQuery(p.Payload)
	if err != nil || !h.Targets.Match(q.Questions[0].Name) {
		return pass(raw)
	}
	name, qtype := q.Questions[0].Name, q.Questions[0].Type

	var addrs []netip.Addr
	ttl := uint32(emptyAnswerTTL)
	if qtype == dnsmsg.TypeA {
		addrs, ttl, err = h.Resolver.Resolve(ctx, name, qtype)
		if err != nil {
			h.log().Warn("doh failed, passing query through", "name", name, "err", err)
			return pass(raw)
		}
		h.Targets.AddIPs(addrs, time.Duration(ttl)*time.Second)
	}
	h.log().Debug("dns answered", "name", name, "type", qtype, "addrs", addrs)
	reply := packet.NewUDP(p.Dst, p.Src, p.DstPort, p.SrcPort, dnsmsg.BuildResponse(q, addrs, ttl))
	return []desync.Out{{Data: reply.Serialize(), Inbound: true}}
}

// HandleTCP desyncs ClientHellos whose SNI is a target.
func (h *Handlers) HandleTCP(raw []byte) []desync.Out {
	p, err := packet.Parse(raw)
	if err != nil || p.Proto != packet.ProtoTCP || !tlsparse.IsClientHello(p.Payload) {
		return pass(raw)
	}
	name, _, ok := tlsparse.SNI(p.Payload)
	switch {
	case ok && !h.Targets.Match(name):
		return pass(raw)
	case !ok && !h.Targets.HasIP(p.Dst):
		// SNI not in this segment (large Chromium ClientHello): fall back
		// to the destination IP learned from DNS or the static range.
		return pass(raw)
	}
	h.log().Debug("desync tcp", "sni", name, "dst", p.Dst)
	return desync.ApplyTCP(p, h.Strategy)
}

// HandleUDP drops QUIC to target IPs and adds decoys before voice handshakes.
func (h *Handlers) HandleUDP(raw []byte) []desync.Out {
	p, err := packet.Parse(raw)
	if err != nil || p.Proto != packet.ProtoUDP {
		return pass(raw)
	}
	switch {
	case p.DstPort == 443 && desync.IsQUICInitial(p.Payload) && h.Targets.HasIP(p.Dst):
		h.log().Debug("drop quic", "dst", p.Dst)
		return nil
	case desync.IsDiscordIPDiscovery(p.Payload) || desync.IsSTUN(p.Payload):
		h.log().Debug("voice fake", "dst", p.Dst, "port", p.DstPort)
		return desync.ApplyVoice(p, h.Strategy)
	}
	return pass(raw)
}
