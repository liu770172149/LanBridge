// Package tun provides a minimal virtual network interface abstraction over
// the platform drivers we actually support: wintun on Windows and /dev/net/tun
// on Linux (including inside Docker, where the container needs NET_ADMIN).
package tun

// Device is a virtual L3 interface that moves raw IP packets.
//
// Reads and writes are each one packet. Both block. Implementations must be
// safe for one concurrent reader and one concurrent writer, which is exactly
// how the VPN loop uses them.
type Device interface {
	// ReadPacket returns the next inbound IP packet. The slice is owned by
	// the caller and must not be reused by the device.
	ReadPacket() ([]byte, error)
	// WritePacket injects one outbound IP packet into the interface.
	WritePacket(pkt []byte) error
	// Name is the OS-visible interface name, e.g. "lanbridge".
	Name() string
	// MTU reports the maximum packet size the device accepts, without the
	// tunnel header.
	MTU() int
	// Close tears the interface down, but leaves any persistent adapter
	// object alone so the next start reuses the same LUID and its routes.
	Close() error
}

// Config describes the interface to create or attach to.
type Config struct {
	// Name is the interface name. On Windows this is the wintun adapter
	// name; on Linux it is the device name shown by `ip link`.
	Name string
	// MTU is the tunnel MTU, header excluded. Must be >= 1280.
	MTU int
	// WintunPath is the directory holding wintun.dll on Windows. Ignored
	// elsewhere. Empty means "next to the executable, then System32".
	WintunPath string
}

// clampMTU keeps MTU in a range that cannot break IPv6.
//
// 1280 is the RFC 8200 minimum link MTU: any smaller and IPv6 fragments or
// fails outright. 1420 is the safe default for a tunnel carried over a
// 1500-byte path, leaving room for the outer IPv6+UDP header (48 bytes) and
// a little slack.
func clampMTU(mtu int) int {
	if mtu <= 0 {
		return DefaultMTU
	}
	if mtu < 1280 {
		return 1280
	}
	if mtu > 9000 {
		return 9000
	}
	return mtu
}

// DefaultMTU is 1420: 1500 minus 60 bytes of outer IPv6/UDP overhead with
// margin, and comfortably above the IPv6 minimum.
const DefaultMTU = 1420
