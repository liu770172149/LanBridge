// Package ice implements a small, dependency-free subset of RFC 8445 ICE:
// candidate gathering, STUN connectivity checks, and pair nomination with an
// IPv6-first priority policy.
//
// It is deliberately not a full ICE implementation. There is no TURN, no
// trickle-ICE over a separate channel, and no DTLS. What it does implement is
// the part that actually matters for a self-hosted mesh:
//
//   - host candidates from every usable interface (global v6 ranked first)
//   - optional srflx candidates learned from a STUN server
//   - authenticated connectivity checks between every local/remote pair
//   - deterministic nomination of the best working pair
//
// Packets are carried unreliably, exactly like WireGuard. That is correct for
// a tunnel that transports IP: TCP does its own retransmission, UDP expects
// loss. Adding an ARQ layer here would create the classic "TCP meltdown" and
// buy nothing.
package ice

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// STUN constants per RFC 5389.
const (
	stunMagicCookie = 0x2112A442

	stunTypeBindingRequest  = 0x0001
	stunTypeBindingSuccess  = 0x0101
	stunAttrMappedAddress   = 0x0001
	stunAttrXorMappedAddr   = 0x0020
	stunAttrSoftware        = 0x8022
	stunAttrUsername        = 0x0006
	stunAttrMessageIntegrity = 0x0008
)

// ErrNoResponse means a probe timed out.
var ErrNoResponse = errors.New("stun: no response")

// txID is a 12-byte STUN transaction identifier.
type txID [12]byte

func newTxID() txID {
	var t txID
	_, _ = rand.Read(t[:])
	return t
}

// buildBindingRequest constructs a minimal Binding request. The optional
// username attribute carries the short-term credential from the connection
// handshake, which lets a peer distinguish a real probe from a stray packet.
func buildBindingRequest(username string) ([]byte, txID) {
	id := newTxID()
	var attrs []byte
	if username != "" {
		attrs = appendAttr(attrs, stunAttrUsername, []byte(username))
	}
	attrs = appendAttr(attrs, stunAttrSoftware, []byte("lanbridge"))
	return assemble(stunTypeBindingRequest, id, attrs), id
}

func assemble(msgType uint16, id txID, attrs []byte) []byte {
	b := make([]byte, 20+len(attrs))
	binary.BigEndian.PutUint16(b[0:], msgType)
	binary.BigEndian.PutUint16(b[2:], uint16(len(attrs)))
	binary.BigEndian.PutUint32(b[4:], stunMagicCookie)
	copy(b[8:20], id[:])
	copy(b[20:], attrs)
	return b
}

// appendAttr appends a length-prefixed attribute, padded to a 4-byte boundary.
func appendAttr(dst []byte, attrType uint16, val []byte) []byte {
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint16(hdr[0:], attrType)
	binary.BigEndian.PutUint16(hdr[2:], uint16(len(val)))
	dst = append(dst, hdr...)
	dst = append(dst, val...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

// isSTUN reports whether b is a plausible STUN message. This is the demux
// predicate on a socket that carries both STUN probes and tunnel payload.
func isSTUN(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	t := binary.BigEndian.Uint16(b[0:])
	if t&0xC000 != 0 { // top two bits must be zero
		return false
	}
	return binary.BigEndian.Uint32(b[4:]) == stunMagicCookie
}

// parseXorMappedAddress extracts the reflexive transport address from a
// Binding success response.
func parseXorMappedAddress(b []byte, id txID) (net.IP, int, error) {
	if len(b) < 20 {
		return nil, 0, errors.New("stun: message too short")
	}
	if binary.BigEndian.Uint16(b[0:]) != stunTypeBindingSuccess {
		return nil, 0, fmt.Errorf("stun: unexpected type %#04x", binary.BigEndian.Uint16(b[0:]))
	}
	if binary.BigEndian.Uint32(b[4:]) != stunMagicCookie {
		return nil, 0, errors.New("stun: bad magic cookie")
	}
	var got txID
	copy(got[:], b[8:20])
	if got != id {
		return nil, 0, errors.New("stun: transaction id mismatch")
	}
	length := int(binary.BigEndian.Uint16(b[2:]))
	end := 20 + length
	if end > len(b) {
		end = len(b)
	}
	for off := 20; off+4 <= end; {
		at := binary.BigEndian.Uint16(b[off:])
		al := int(binary.BigEndian.Uint16(b[off+2:]))
		vstart := off + 4
		vend := vstart + al
		if vend > end || al < 0 {
			break
		}
		val := b[vstart:vend]
		switch at {
		case stunAttrXorMappedAddr, stunAttrMappedAddress:
			ip, port, err := decodeMapped(val, at == stunAttrXorMappedAddr, got)
			if err == nil {
				return ip, port, nil
			}
		}
		off = vend
		for (off-20)%4 != 0 { // attributes are 4-byte aligned
			off++
		}
	}
	return nil, 0, errors.New("stun: no mapped address attribute")
}

func decodeMapped(val []byte, xor bool, id txID) (net.IP, int, error) {
	if len(val) < 8 {
		return nil, 0, errors.New("stun: mapped address too short")
	}
	family := val[1]
	port := int(binary.BigEndian.Uint16(val[2:]))
	raw := make([]byte, len(val)-4)
	copy(raw, val[4:])
	switch family {
	case 0x01: // IPv4
		if len(raw) < 4 {
			return nil, 0, errors.New("stun: short ipv4")
		}
		raw = raw[:4]
		if xor {
			port ^= stunMagicCookie >> 16
			var m [4]byte
			binary.BigEndian.PutUint32(m[:], stunMagicCookie)
			for i := 0; i < 4; i++ {
				raw[i] ^= m[i]
			}
		}
	case 0x02: // IPv6
		if len(raw) < 16 {
			return nil, 0, errors.New("stun: short ipv6")
		}
		raw = raw[:16]
		if xor {
			port ^= stunMagicCookie >> 16
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:], stunMagicCookie)
			copy(mask[4:], id[:])
			for i := 0; i < 16; i++ {
				raw[i] ^= mask[i]
			}
		}
	default:
		return nil, 0, fmt.Errorf("stun: unknown address family %#x", family)
	}
	return net.IP(raw), port, nil
}

// Discover maps a UDP socket's external address via a STUN server such as
// stun.l.google.com:19302. Returns the reflexive address, or an error.
//
// This is what makes IPv4 hole punching possible when the host sits behind
// NAT: without a srflx candidate, a remote peer only sees unroutable RFC1918
// addresses and has nothing to punch toward.
func Discover(conn *net.UDPConn, server string, timeout time.Duration) (net.IP, int, error) {
	raddr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return nil, 0, fmt.Errorf("resolve %s: %w", server, err)
	}
	req, id := buildBindingRequest("")
	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return nil, 0, fmt.Errorf("send to %s: %w", server, err)
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 1500)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return nil, 0, ErrNoResponse
			}
			return nil, 0, err
		}
		if !isSTUN(buf[:n]) {
			continue // a tunnel packet arrived first; ignore and keep reading
		}
		if from.String() != raddr.String() && !sameIP(from.IP, raddr.IP) {
			continue
		}
		ip, port, err := parseXorMappedAddress(buf[:n], id)
		if err != nil {
			continue
		}
		return ip, port, nil
	}
	return nil, 0, ErrNoResponse
}

func sameIP(a, b net.IP) bool { return a.Equal(b) }
