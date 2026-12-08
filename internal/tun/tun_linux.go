//go:build linux

package tun

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// ifReq mirrors struct ifreq for the ioctls we need. Only the fields up to
// ifr_ifru are used; the union is opaque to us and sized by the kernel ABI.
type ifReq struct {
	Name  [16]byte
	Flags uint16
	_     [22]byte // padding to sizeof(struct ifreq) == 40
}

const (
	tunSetIff = 0x400454ca

	iffTun   = 0x0001
	iffNoPi  = 0x1000 // IFF_NO_PI: no 4-byte packet-info prefix
	iffTap   = 0x0002
	iffMultiQ = 0x0100

	tunDev = "/dev/net/tun"
)

// linuxDev is the /dev/net/tun implementation.
type linuxDev struct {
	f    *os.File
	name string
	mtu  int
}

// Open creates or attaches to a tun device.
//
// IFF_NO_PI is essential: without it every read is prefixed with a 4-byte
// packet-info header that we would have to strip, and worse, writes would need
// it too. With the flag the device speaks raw IP, which is what the tunnel
// wants.
func Open(cfg Config) (Device, error) {
	if cfg.Name == "" {
		cfg.Name = "lanbridge"
	}
	f, err := os.OpenFile(tunDev, os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w (需要 CAP_NET_ADMIN 与 /dev/net/tun)", tunDev, err)
	}

	var req ifReq
	copy(req.Name[:15], cfg.Name)
	req.Flags = iffTun | iffNoPi

	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		uintptr(tunSetIff),
		uintptr(unsafe.Pointer(&req)),
	); errno != 0 {
		f.Close()
		return nil, fmt.Errorf("TUNSETIFF %s: %w", cfg.Name, errno)
	}

	name := cString(req.Name[:])
	return &linuxDev{
		f:    f,
		name: name,
		mtu:  clampMTU(cfg.MTU),
	}, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func (d *linuxDev) ReadPacket() ([]byte, error) {
	// One packet per read. 65535 covers the largest IP packet the kernel
	// can hand us before fragmentation.
	buf := make([]byte, 65535)
	n, err := d.f.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (d *linuxDev) WritePacket(pkt []byte) error {
	_, err := d.f.Write(pkt)
	return err
}

func (d *linuxDev) Name() string { return d.name }
func (d *linuxDev) MTU() int     { return d.mtu }

func (d *linuxDev) Close() error { return d.f.Close() }
