package vpn

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/liu770172149/LanBridge/internal/ice"
)

// Frame types. The first byte of every datagram we send is the type, which is
// how the receiver tells tunnel payload from protocol chatter without parsing
// STUN headers twice.
const (
	frameData      byte = 0x01
	frameKeepalive byte = 0x02
)

// Header is the per-datagram envelope: 1 type byte, then the payload.
//
// There is deliberately no length field. UDP already delimits datagrams, so a
// length prefix would be pure overhead on the hot path — 2 bytes per packet at
// 1400 MTU is 0.14% of every packet, and it buys nothing.
//
// There is also no ARQ. The tunnel carries IP packets, so TCP does its own
// retransmission and UDP expects loss. Layering reliable delivery here would
// produce the classic TCP-over-TCP meltdown while adding latency for traffic
// that never asked for it.
const headerLen = 1

// Engine moves packets between a TUN device and a nominated ICE pair.
type Engine struct {
	Agent *ice.Agent
	Dev   Device

	sentPkts   atomic.Uint64
	recvPkts   atomic.Uint64
	sentBytes  atomic.Uint64
	recvBytes  atomic.Uint64
	dropped    atomic.Uint64
	lastActive atomic.Int64

	once   sync.Once
	done   chan struct{}
	closed atomic.Bool

	// OnError reports non-fatal tunnel errors (device closed, no route yet).
	OnError func(error)
}

// Device is the minimal TUN surface the engine needs, declared here so the vpn
// package does not import the platform-specific tun package (which keeps the
// engine unit-testable with a fake device).
type Device interface {
	ReadPacket() ([]byte, error)
	WritePacket(pkt []byte) error
	MTU() int
	Name() string
	// Close releases the device. The engine owns the device it is handed,
	// so Close tears it down after the loops have stopped.
	Close() error
}

// New wires an engine. Nothing is started yet.
func New(agent *ice.Agent, dev Device) *Engine {
	return &Engine{Agent: agent, Dev: dev, done: make(chan struct{})}
}

// Start launches both directions and the keepalive ticker, then blocks until
// Close or a fatal device error.
func (e *Engine) Start() {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); e.tunToWire() }()
	go func() { defer wg.Done(); e.wireToTun() }()
	go e.keepaliveLoop()

	e.Agent.OnPayload = func(data []byte) {
		e.handleFrame(data)
	}

	wg.Wait()
}

// FrameOutbound wraps one IP packet in a tunnel frame, reusing buf as scratch
// so the hot path allocates nothing.
//
// It returns ok=false when the packet does not fit the tunnel MTU. The MTU is
// already the *payload* budget: the interface MTU is what the kernel will hand
// us, and the outer IPv6/UDP headers (48 bytes) were subtracted when the MTU
// was chosen. Allowing even one extra byte here would emit a datagram that the
// path has to fragment, and most middleboxes drop non-first fragments — which
// is precisely the failure this guard exists to prevent.
//
// Exported so the selftest binary can exercise the real arithmetic instead of
// re-deriving it (a re-derivation cannot catch a bug in this function).
func FrameOutbound(pkt []byte, mtu int, buf []byte) ([]byte, bool) {
	if len(pkt)+headerLen > mtu {
		return nil, false
	}
	buf = buf[:0]
	buf = append(buf, frameData)
	buf = append(buf, pkt...)
	return buf, true
}

// tunToWire reads IP packets from the interface and ships them.
func (e *Engine) tunToWire() {
	buf := make([]byte, 0, 65535)
	for {
		select {
		case <-e.done:
			return
		default:
		}
		pkt, err := e.Dev.ReadPacket()
		if err != nil {
			if e.closed.Load() {
				return
			}
			if e.OnError != nil {
				e.OnError(fmt.Errorf("读取 TUN 失败: %w", err))
			}
			return
		}
		if len(pkt) == 0 {
			continue
		}

		// Drop oversize packets rather than let the outer path fragment
		// them: a fragmented UDP tunnel packet is exactly what breaks NAT
		// traversal, since most middleboxes drop non-first fragments.
		frame, ok := FrameOutbound(pkt, e.Dev.MTU(), buf)
		if !ok {
			e.dropped.Add(1)
			continue
		}
		buf = frame

		if err := e.Agent.Send(frame); err != nil {
			// No nominated pair yet, or the path just died. Dropping is
			// correct: the transport above us retries.
			if errors.Is(err, ice.ErrNotNominated) {
				e.dropped.Add(1)
				time.Sleep(20 * time.Millisecond)
				continue
			}
			e.dropped.Add(1)
			continue
		}
		e.sentPkts.Add(1)
		e.sentBytes.Add(uint64(len(pkt)))
		e.lastActive.Store(time.Now().UnixNano())
	}
}

// wireToTun is invoked from the ICE agent's payload callback.
func (e *Engine) handleFrame(data []byte) {
	if len(data) < headerLen {
		return
	}
	switch data[0] {
	case frameData:
		pkt := data[headerLen:]
		if len(pkt) == 0 {
			return
		}
		if err := e.Dev.WritePacket(pkt); err != nil {
			if e.closed.Load() {
				return
			}
			if e.OnError != nil {
				e.OnError(fmt.Errorf("写入 TUN 失败: %w", err))
			}
			return
		}
		e.recvPkts.Add(1)
		e.recvBytes.Add(uint64(len(pkt)))
		e.lastActive.Store(time.Now().UnixNano())

	case frameKeepalive:
		e.lastActive.Store(time.Now().UnixNano())

	default:
		// Unknown frame type: a newer peer, or garbage. Ignore rather
		// than poison the tunnel.
	}
}

// wireToTun exists to satisfy the two-goroutine shape; the ICE agent's
// callback does the actual work. It just parks until shutdown.
func (e *Engine) wireToTun() {
	<-e.done
}

// keepaliveLoop keeps the NAT mapping and the far side's conntrack entry
// alive. 15 s is well under the 30 s UDP timeout used by virtually every
// consumer router and by Linux's default nf_conntrack_udp_timeout of 30 s,
// while being light enough to run on a battery-powered laptop.
func (e *Engine) keepaliveLoop() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-e.done:
			return
		case <-t.C:
			_ = e.Agent.SendKeepalive()
			e.lastActive.Store(time.Now().UnixNano())
		}
	}
}

// Stats is a point-in-time snapshot for the status API.
type Stats struct {
	SentPackets  uint64 `json:"sent_packets"`
	RecvPackets  uint64 `json:"recv_packets"`
	SentBytes    uint64 `json:"sent_bytes"`
	RecvBytes    uint64 `json:"recv_bytes"`
	Dropped      uint64 `json:"dropped"`
	IdleMs       int64  `json:"idle_ms"`
	Interface    string `json:"interface"`
	MTU          int    `json:"mtu"`
}

func (e *Engine) Stats() Stats {
	s := Stats{
		SentPackets: e.sentPkts.Load(),
		RecvPackets: e.recvPkts.Load(),
		SentBytes:   e.sentBytes.Load(),
		RecvBytes:   e.recvBytes.Load(),
		Dropped:     e.dropped.Load(),
		Interface:   e.Dev.Name(),
		MTU:         e.Dev.MTU(),
	}
	if t := e.lastActive.Load(); t > 0 {
		s.IdleMs = (time.Now().UnixNano() - t) / int64(time.Millisecond)
	}
	return s
}

// Close stops the engine and releases the device.
func (e *Engine) Close() error {
	e.once.Do(func() {
		e.closed.Store(true)
		close(e.done)
		e.Agent.Stop()
		_ = e.Dev.Close()
	})
	return nil
}

// EncodeKeepalive builds a keepalive frame (exported for tests).
func EncodeKeepalive() []byte { return []byte{frameKeepalive} }

// EncodeData builds a data frame around one IP packet (exported for tests).
func EncodeData(pkt []byte) []byte {
	out := make([]byte, 0, len(pkt)+headerLen)
	out = append(out, frameData)
	out = append(out, pkt...)
	return out
}

// Decode splits a frame into its type and payload (exported for tests).
func Decode(b []byte) (byte, []byte, error) {
	if len(b) < headerLen {
		return 0, nil, errors.New("vpn: frame too short")
	}
	return b[0], b[headerLen:], nil
}

var _ = binary.BigEndian // keep the import if framing grows a length field
