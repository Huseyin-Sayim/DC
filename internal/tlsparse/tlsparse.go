// Package tlsparse finds the SNI in a TLS ClientHello and builds fake ClientHellos.
package tlsparse

import "encoding/binary"

// IsClientHello reports whether payload starts with a TLS handshake record
// containing a ClientHello.
func IsClientHello(payload []byte) bool {
	return len(payload) >= 6 && payload[0] == 0x16 && payload[5] == 0x01
}

// SNI returns the server name and its byte offset inside payload. The record
// may be truncated (ClientHello spread over several TCP segments); ok is
// false unless the whole name is inside payload.
func SNI(payload []byte) (name string, offset int, ok bool) {
	if !IsClientHello(payload) {
		return "", 0, false
	}
	b := payload
	off := 5 + 4 + 2 + 32 // record hdr, handshake hdr, version, random
	skip := func(lenBytes int) bool {
		if off+lenBytes > len(b) {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(b[off+i])
		}
		off += lenBytes + n
		return off <= len(b)
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return "", 0, false
	}
	if off+2 > len(b) {
		return "", 0, false
	}
	off += 2 // extensions length; real bounds come from len(b)
	for off+4 <= len(b) {
		typ := binary.BigEndian.Uint16(b[off:])
		extLen := int(binary.BigEndian.Uint16(b[off+2:]))
		off += 4
		if typ != 0 {
			off += extLen
			continue
		}
		// server_name: list len (2), name type (1), name len (2), name
		if off+5 > len(b) || b[off+2] != 0 {
			return "", 0, false
		}
		n := int(binary.BigEndian.Uint16(b[off+3:]))
		start := off + 5
		if n == 0 || start+n > len(b) {
			return "", 0, false
		}
		return string(b[start : start+n]), start, true
	}
	return "", 0, false
}

// FakeClientHello builds a well formed ClientHello record for sni, padded
// with the padding extension to exactly size bytes when size allows.
func FakeClientHello(sni string, size int) []byte {
	var ext []byte
	// server_name
	ext = binary.BigEndian.AppendUint16(ext, 0)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)+5))
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)+3))
	ext = append(ext, 0)
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(sni)))
	ext = append(ext, sni...)
	// supported_groups: x25519, secp256r1
	ext = append(ext, 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17)
	// signature_algorithms: ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
	ext = append(ext, 0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01)

	body := []byte{0x03, 0x03}
	for i := 0; i < 32; i++ { // random
		body = append(body, byte(i*7+1))
	}
	body = append(body, 32) // session id
	for i := 0; i < 32; i++ {
		body = append(body, byte(i*13+5))
	}
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0xc0, 0x2b, 0xc0, 0x2f) // cipher suites
	body = append(body, 0x01, 0x00)                                     // compression: null

	min := 5 + 4 + len(body) + 2 + len(ext)
	if pad := size - min - 4; pad >= 0 {
		ext = binary.BigEndian.AppendUint16(ext, 0x0015)
		ext = binary.BigEndian.AppendUint16(ext, uint16(pad))
		ext = append(ext, make([]byte, pad)...)
	}
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01}
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(hs)))
	return append(rec, hs...)
}
