package vpn

import (
	"bytes"
	"testing"
)

// fakeDevice is the in-memory stand-in for a TUN adapter. It lets these tests
// exercise the real framing and MTU policy without administrator rights to
// create a wintun or /dev/net/tun interface.
type fakeDevice struct {
	name   string
	mtu    int
	toRead [][]byte
	wrote  [][]byte
	closed bool
}

func (d *fakeDevice) ReadPacket() ([]byte, error) {
	if len(d.toRead) == 0 {
		return nil, nil
	}
	p := d.toRead[0]
	d.toRead = d.toRead[1:]
	return p, nil
}

func (d *fakeDevice) WritePacket(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	d.wrote = append(d.wrote, cp)
	return nil
}

func (d *fakeDevice) MTU() int     { return d.mtu }
func (d *fakeDevice) Name() string { return d.name }
func (d *fakeDevice) Close() error { d.closed = true; return nil }

func TestFrameRoundTrip(t *testing.T) {
	// A minimal IPv4 header: version 4, IHL 5, total length 40. The tunnel
	// carries whatever the OS hands it, so the only contract under test is
	// that the payload survives byte for byte.
	pkt := make([]byte, 40)
	pkt[0] = 0x45
	pkt[2], pkt[3] = 0x00, 0x28
	for i := 20; i < 40; i++ {
		pkt[i] = byte(i)
	}

	frame := EncodeData(pkt)
	if len(frame) != len(pkt)+1 {
		t.Fatalf("frame length = %d, want %d", len(frame), len(pkt)+1)
	}
	if frame[0] != frameData {
		t.Fatalf("frame type = %#x, want %#x", frame[0], frameData)
	}

	typ, body, err := Decode(frame)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if typ != frameData {
		t.Fatalf("decoded type = %#x, want %#x", typ, frameData)
	}
	if !bytes.Equal(body, pkt) {
		t.Fatal("payload changed in transit")
	}
}

func TestKeepaliveFrame(t *testing.T) {
	f := EncodeKeepalive()
	if len(f) != 1 {
		t.Fatalf("keepalive frame length = %d, want 1", len(f))
	}
	typ, body, err := Decode(f)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if typ != frameKeepalive {
		t.Fatalf("type = %#x, want %#x", typ, frameKeepalive)
	}
	if len(body) != 0 {
		t.Fatalf("keepalive carried %d payload bytes", len(body))
	}
}

func TestDecodeEmpty(t *testing.T) {
	// An empty datagram is a protocol error, not a crash.
	if _, _, err := Decode(nil); err == nil {
		t.Fatal("empty frame decoded without error")
	}
}

func TestOversizeIsDropped(t *testing.T) {
	// A packet that would make the outer datagram fragment must be refused;
	// a fragmented tunnel packet is what NATs and middleboxes silently drop.
	const mtu = 1420
	big := make([]byte, mtu+1)
	if _, ok := FrameOutbound(big, mtu, nil); ok {
		t.Fatal("oversize packet was accepted")
	}
}

func TestFitIsAccepted(t *testing.T) {
	// mtu-1 payload plus the one-byte frame header is exactly the budget.
	const mtu = 1420
	exact := make([]byte, mtu-1)
	out, ok := FrameOutbound(exact, mtu, nil)
	if !ok {
		t.Fatal("packet at the MTU limit was rejected")
	}
	if len(out) != mtu {
		t.Fatalf("frame = %d bytes, want %d", len(out), mtu)
	}
}
