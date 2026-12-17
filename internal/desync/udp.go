package desync

import "dsk/internal/packet"

// IsDiscordIPDiscovery matches Discord's 74 byte voice IP discovery request.
func IsDiscordIPDiscovery(payload []byte) bool {
	return len(payload) == 74 && payload[0] == 0x00 && payload[1] == 0x01 && payload[2] == 0x00 && payload[3] == 0x46
}

// IsSTUN matches a STUN message (magic cookie 0x2112A442).
func IsSTUN(payload []byte) bool {
	return len(payload) >= 20 && payload[0] < 0x40 &&
		payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xA4 && payload[7] == 0x42
}

// IsQUICInitial matches a padded QUIC long header packet.
func IsQUICInitial(payload []byte) bool {
	return len(payload) >= 1200 && payload[0]&0xC0 == 0xC0
}

// ApplyVoice sends s.Repeats zero-payload decoys with TTL s.VoiceTTL before
// the original voice packet.
func ApplyVoice(p *packet.Packet, s Strategy) []Out {
	var out []Out
	if s.VoiceFake {
		f := p.Clone()
		f.Payload = make([]byte, len(p.Payload))
		f.TTL = s.VoiceTTL
		data := f.Serialize()
		for i := 0; i < s.Repeats; i++ {
			out = append(out, Out{Data: data})
		}
	}
	return append(out, Out{Data: p.Serialize()})
}
