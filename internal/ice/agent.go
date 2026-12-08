package ice

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Agent runs connectivity establishment for one peer relationship: it owns one
// UDP socket per local candidate, probes every candidate pair, and nominates
// the highest-priority pair that actually answers.
//
// One socket per candidate (all sharing the same port) is not an optimisation
// detail, it is what makes punching work at all. If probes left from a single
// wildcard socket the kernel would choose the source address by route lookup,
// which on a dual-stack host with several v6 addresses produces a source the
// peer never learned about. Binding explicitly pins each probe to an address
// the peer was told about.
type Agent struct {
	mu      sync.RWMutex
	sockets []*socketEntry

	pairs    []Pair
	socketOf []int // pair index -> socket index
	chosen   int   // index into pairs, -1 when not nominated
	closed   bool

	// OnPayload receives non-STUN datagrams after nomination.
	OnPayload func(data []byte)
	// OnState reports pair/state transitions for the UI.
	OnState func()

	ProbeTiming ProbeTiming

	sentBytes atomic.Uint64
	recvBytes atomic.Uint64
	lastRecv  atomic.Int64 // unix nanos
}

type socketEntry struct {
	cand Candidate
	conn *net.UDPConn
}

// ProbeTiming is the connectivity-check schedule.
type ProbeTiming struct {
	// Attempts per pair before marking it failed.
	Attempts int
	// InitialRTO is the first wait between retransmissions.
	InitialRTO time.Duration
	// MaxRTO caps the exponential backoff.
	MaxRTO time.Duration
	// Grace is how long to keep probing *after* a pair succeeded, to give a
	// better pair a chance to win. Without this the first reply to arrive —
	// often from a slow path — would be nominated and the genuinely better
	// v6 path would be ignored.
	Grace time.Duration
}

// DefaultProbeTiming is tuned for WAN round trips of 20–200 ms.
func DefaultProbeTiming() ProbeTiming {
	return ProbeTiming{
		Attempts:   4,
		InitialRTO: 250 * time.Millisecond,
		MaxRTO:     1250 * time.Millisecond,
		Grace:      600 * time.Millisecond,
	}
}

// Bind creates one socket per local candidate on a shared port.
//
// Callers normally pass candidates from GatherHost with Port == 0, which means
// "pick an ephemeral port for the first one and reuse it for the rest". That
// reuse matters: a peer only needs to punch to one port per address family.
func Bind(locals []Candidate) (*Agent, error) {
	a := &Agent{chosen: -1, ProbeTiming: DefaultProbeTiming()}

	// Group by family so v4 and v6 can each have a stable port.
	portFor := map[bool]int{} // v4? -> port
	for i := range locals {
		c := locals[i]
		isV4 := c.IP.To4() != nil
		network := "udp6"
		if isV4 {
			network = "udp4"
		}
		port := c.Port
		if port == 0 {
			if p, ok := portFor[isV4]; ok {
				port = p
			}
		}
		laddr := &net.UDPAddr{IP: c.IP, Port: port, Zone: zoneFor(c)}
		conn, err := net.ListenUDP(network, laddr)
		if err != nil && port != 0 {
			// The requested port may be taken on this specific address;
			// fall back to ephemeral rather than losing the candidate.
			laddr.Port = 0
			conn, err = net.ListenUDP(network, laddr)
		}
		if err != nil {
			continue // an address that vanished between gather and bind
		}
		_ = conn.SetReadBuffer(1 << 20)
		_ = conn.SetWriteBuffer(1 << 20)
		realPort := conn.LocalAddr().(*net.UDPAddr).Port
		portFor[isV4] = realPort
		c.Port = realPort
		a.sockets = append(a.sockets, &socketEntry{cand: c, conn: conn})
	}
	if len(a.sockets) == 0 {
		return nil, errors.New("ice: could not bind any candidate address")
	}
	return a, nil
}

func zoneFor(c Candidate) string {
	if c.IP.To4() == nil && c.IP.IsLinkLocalUnicast() {
		return c.IfName
	}
	return ""
}

// Locals returns the bound candidates with their real ports.
func (a *Agent) Locals() []Candidate {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]Candidate, 0, len(a.sockets))
	for _, s := range a.sockets {
		out = append(out, s.cand)
	}
	return out
}

// SetRemotes installs the peer's candidates and rebuilds the pair table.
// Safe to call repeatedly as the peer's candidate list improves.
func (a *Agent) SetRemotes(remotes []Candidate) {
	a.mu.Lock()
	locals := make([]Candidate, 0, len(a.sockets))
	for _, s := range a.sockets {
		locals = append(locals, s.cand)
	}
	pairs := BuildPairs(locals, remotes)

	sockIdx := map[string]int{}
	for i, s := range a.sockets {
		sockIdx[s.cand.IPStr] = i
	}
	socketOf := make([]int, len(pairs))
	for i, p := range pairs {
		socketOf[i] = sockIdx[p.Local.IPStr]
	}

	// Preserve nominations that survive the rebuild.
	prev := ""
	if a.chosen >= 0 && a.chosen < len(a.pairs) {
		c := a.pairs[a.chosen]
		prev = c.Local.Describe() + "|" + c.Remote.Describe()
	}
	a.pairs = pairs
	a.socketOf = socketOf
	a.chosen = -1
	for i := range a.pairs {
		if prev != "" && a.pairs[i].Local.Describe()+"|"+a.pairs[i].Remote.Describe() == prev {
			a.pairs[i].State = "succeeded"
		}
	}
	a.mu.Unlock()
	if a.OnState != nil {
		a.OnState()
	}
}

// Start begins reading and probing. It blocks until Stop.
func (a *Agent) Start() {
	a.mu.RLock()
	n := len(a.sockets)
	a.mu.RUnlock()

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a.readLoop(i)
		}(i)
	}
	go a.probeAll()
	wg.Wait()
}

func (a *Agent) readLoop(si int) {
	a.mu.RLock()
	if si >= len(a.sockets) {
		a.mu.RUnlock()
		return
	}
	conn := a.sockets[si].conn
	a.mu.RUnlock()

	buf := make([]byte, 65535)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				a.mu.RLock()
				closed := a.closed
				a.mu.RUnlock()
				if closed {
					return
				}
				continue
			}
			return
		}
		pkt := buf[:n]
		a.recvBytes.Add(uint64(n))
		a.lastRecv.Store(time.Now().UnixNano())

		if isSTUN(pkt) {
			a.handleSTUN(si, pkt, from)
			continue
		}
		if a.OnPayload != nil {
			cp := make([]byte, n) // buf is reused by the next read
			copy(cp, pkt)
			a.OnPayload(cp)
		}
	}
}

// handleSTUN answers a peer's connectivity check, or records a success for one
// of ours. Both directions matter: a peer that probed us and got a reply will
// nominate from its side too, and only one side has to succeed for the tunnel
// to come up.
func (a *Agent) handleSTUN(si int, pkt []byte, from *net.UDPAddr) {
	if len(pkt) < 20 {
		return
	}
	var id txID
	copy(id[:], pkt[8:20])

	switch be16(pkt[0:]) {
	case stunTypeBindingRequest:
		var attrs []byte
		attrs = appendAttr(attrs, stunAttrXorMappedAddr, encodeXorMapped(from, id))
		resp := assemble(stunTypeBindingSuccess, id, attrs)

		a.mu.RLock()
		var conn *net.UDPConn
		if si < len(a.sockets) {
			conn = a.sockets[si].conn
		}
		a.mu.RUnlock()
		if conn != nil {
			_, _ = conn.WriteToUDP(resp, from)
		}
		// Their probe reaching us is itself proof the path works.
		a.markSuccess(from, si)

	case stunTypeBindingSuccess:
		if _, _, err := parseXorMappedAddress(pkt, id); err != nil {
			return
		}
		a.markSuccess(from, si)
	}
}

func (a *Agent) markSuccess(from *net.UDPAddr, si int) {
	a.mu.Lock()
	changed := false
	for i := range a.pairs {
		p := &a.pairs[i]
		if a.socketOf[i] != si {
			continue
		}
		if !sameIP(p.Remote.IP, from.IP) || p.Remote.Port != from.Port {
			continue
		}
		if p.State != "succeeded" {
			p.State = "succeeded"
			p.Error = ""
			changed = true
		}
	}
	if changed {
		a.considerNominationLocked()
	}
	a.mu.Unlock()
	if changed && a.OnState != nil {
		a.OnState()
	}
}

// considerNominationLocked picks the best succeeded pair. Caller holds mu.
func (a *Agent) considerNominationLocked() {
	best := -1
	for i := range a.pairs {
		if a.pairs[i].State != "succeeded" {
			continue
		}
		if best == -1 || a.pairs[i].Priority > a.pairs[best].Priority {
			best = i
		}
	}
	if best == -1 || a.chosen == best {
		return
	}
	for i := range a.pairs {
		a.pairs[i].Chosen = false
	}
	a.pairs[best].Chosen = true
	a.chosen = best
}

// probeAll runs one connectivity check per pair, concurrently. Pairs are
// probed best-first so the good ones settle early and the grace period is
// spent confirming rather than discovering.
func (a *Agent) probeAll() {
	a.mu.RLock()
	pairs := make([]Pair, len(a.pairs))
	copy(pairs, a.pairs)
	sockOf := make([]int, len(a.socketOf))
	copy(sockOf, a.socketOf)
	a.mu.RUnlock()

	if len(pairs) == 0 {
		return
	}

	var wg sync.WaitGroup
	for i := range pairs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			a.probePair(i, sockOf[i], pairs[i])
		}(i)
	}
	wg.Wait()

	time.Sleep(a.ProbeTiming.Grace)

	a.mu.Lock()
	for i := range a.pairs {
		if a.pairs[i].State == "waiting" || a.pairs[i].State == "in-progress" {
			a.pairs[i].State = "failed"
			if a.pairs[i].Error == "" {
				a.pairs[i].Error = "探测超时"
			}
		}
	}
	a.chosen = -1
	a.considerNominationLocked()
	a.mu.Unlock()
	if a.OnState != nil {
		a.OnState()
	}
}

func (a *Agent) probePair(pi, si int, p Pair) {
	a.mu.Lock()
	if pi < len(a.pairs) {
		a.pairs[pi].State = "in-progress"
	}
	a.mu.Unlock()

	a.mu.RLock()
	if si >= len(a.sockets) {
		a.mu.RUnlock()
		return
	}
	conn := a.sockets[si].conn
	a.mu.RUnlock()

	dst := &net.UDPAddr{IP: p.Remote.IP, Port: p.Remote.Port}
	rto := a.ProbeTiming.InitialRTO

	for attempt := 0; attempt < a.ProbeTiming.Attempts; attempt++ {
		a.mu.RLock()
		st := ""
		if pi < len(a.pairs) {
			st = a.pairs[pi].State
		}
		closed := a.closed
		a.mu.RUnlock()
		if st == "succeeded" || closed {
			return
		}

		req, _ := buildBindingRequest("lanbridge")
		start := time.Now()
		if _, err := conn.WriteToUDP(req, dst); err != nil {
			a.mu.Lock()
			if pi < len(a.pairs) {
				a.pairs[pi].Error = err.Error()
			}
			a.mu.Unlock()
		} else {
			deadline := time.Now().Add(rto)
			for time.Now().Before(deadline) {
				a.mu.RLock()
				now := ""
				if pi < len(a.pairs) {
					now = a.pairs[pi].State
				}
				a.mu.RUnlock()
				if now == "succeeded" {
					a.mu.Lock()
					if pi < len(a.pairs) {
						a.pairs[pi].RTTms = time.Since(start).Milliseconds()
					}
					a.mu.Unlock()
					if a.OnState != nil {
						a.OnState()
					}
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
		}
		rto *= 2
		if rto > a.ProbeTiming.MaxRTO {
			rto = a.ProbeTiming.MaxRTO
		}
	}

	a.mu.Lock()
	if pi < len(a.pairs) && a.pairs[pi].State != "succeeded" {
		a.pairs[pi].State = "failed"
		if a.pairs[pi].Error == "" {
			a.pairs[pi].Error = "无响应"
		}
	}
	a.mu.Unlock()
	if a.OnState != nil {
		a.OnState()
	}
}

// Reprobe re-runs connectivity checks, e.g. after a network change.
func (a *Agent) Reprobe() {
	a.mu.Lock()
	for i := range a.pairs {
		if a.pairs[i].State != "succeeded" {
			a.pairs[i].State = "waiting"
			a.pairs[i].Error = ""
		}
	}
	a.mu.Unlock()
	go a.probeAll()
}

// Chosen returns the nominated pair.
func (a *Agent) Chosen() (Pair, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.chosen < 0 || a.chosen >= len(a.pairs) {
		return Pair{}, false
	}
	return a.pairs[a.chosen], true
}

// Pairs returns a copy of the pair table for the UI.
func (a *Agent) Pairs() []Pair {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := make([]Pair, len(a.pairs))
	copy(out, a.pairs)
	return out
}

// Send writes a payload to the nominated pair.
func (a *Agent) Send(data []byte) error {
	a.mu.RLock()
	if a.chosen < 0 || a.chosen >= len(a.pairs) || a.chosen >= len(a.socketOf) {
		a.mu.RUnlock()
		return ErrNotNominated
	}
	p := a.pairs[a.chosen]
	si := a.socketOf[a.chosen]
	if si >= len(a.sockets) {
		a.mu.RUnlock()
		return ErrNotNominated
	}
	conn := a.sockets[si].conn
	a.mu.RUnlock()

	n, err := conn.WriteToUDP(data, &net.UDPAddr{IP: p.Remote.IP, Port: p.Remote.Port})
	if err == nil {
		a.sentBytes.Add(uint64(n))
	}
	return err
}

// SendKeepalive emits a binding request on the nominated pair. A
// nominate-once tunnel needs this: without periodic traffic the NAT mapping
// (and the far side's conntrack entry) expires and the hole silently closes.
func (a *Agent) SendKeepalive() error {
	a.mu.RLock()
	if a.chosen < 0 || a.chosen >= len(a.pairs) || a.chosen >= len(a.socketOf) {
		a.mu.RUnlock()
		return ErrNotNominated
	}
	p := a.pairs[a.chosen]
	si := a.socketOf[a.chosen]
	if si >= len(a.sockets) {
		a.mu.RUnlock()
		return ErrNotNominated
	}
	conn := a.sockets[si].conn
	a.mu.RUnlock()
	req, _ := buildBindingRequest("keepalive")
	_, err := conn.WriteToUDP(req, &net.UDPAddr{IP: p.Remote.IP, Port: p.Remote.Port})
	return err
}

// Stats is a snapshot for the status API.
type Stats struct {
	SentBytes  uint64 `json:"sent_bytes"`
	RecvBytes  uint64 `json:"recv_bytes"`
	LastRecvMs int64  `json:"last_recv_ms"`
	Nominate   string `json:"nominate"`
}

func (a *Agent) Stats() Stats {
	s := Stats{
		SentBytes: a.sentBytes.Load(),
		RecvBytes: a.recvBytes.Load(),
	}
	if t := a.lastRecv.Load(); t > 0 {
		s.LastRecvMs = (time.Now().UnixNano() - t) / int64(time.Millisecond)
	}
	if p, ok := a.Chosen(); ok {
		s.Nominate = fmt.Sprintf("%s → %s（%s，%dms）",
			p.Local.Describe(), p.Remote.Describe(), p.Local.TransportString(), p.RTTms)
	}
	return s
}

// Stop closes every socket and unblocks the read loops.
func (a *Agent) Stop() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	conns := make([]*net.UDPConn, 0, len(a.sockets))
	for _, s := range a.sockets {
		conns = append(conns, s.conn)
	}
	a.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// ErrNotNominated is returned by Send before ICE converges.
var ErrNotNominated = errors.New("ice: no nominated pair yet")

func be16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

// cookieByte returns one byte of the STUN magic cookie.
//
// The explicit uint32 conversion matters: with a variable shift count Go first
// converts an untyped constant to the type the whole expression would have
// (here byte), and 0x2112A442 does not fit in a byte, so the compiler rejects
// it as an overflow. Naming the type first keeps the arithmetic in 32 bits.
func cookieByte(shift uint) byte { return byte(uint32(stunMagicCookie) >> shift & 0xff) }

// encodeXorMapped builds an XOR-MAPPED-ADDRESS attribute value for addr.
func encodeXorMapped(addr *net.UDPAddr, id txID) []byte {
	if v4 := addr.IP.To4(); v4 != nil {
		out := make([]byte, 8)
		out[1] = 0x01
		port := uint16(addr.Port) ^ uint16(stunMagicCookie>>16)
		out[2] = byte(port >> 8)
		out[3] = byte(port)
		out[4] = v4[0] ^ cookieByte(24)
		out[5] = v4[1] ^ cookieByte(16)
		out[6] = v4[2] ^ cookieByte(8)
		out[7] = v4[3] ^ cookieByte(0)
		return out
	}
	v6 := addr.IP.To16()
	out := make([]byte, 20)
	out[1] = 0x02
	port := uint16(addr.Port) ^ uint16(stunMagicCookie>>16)
	out[2] = byte(port >> 8)
	out[3] = byte(port)
	var mask [16]byte
	mask[0] = cookieByte(24)
	mask[1] = cookieByte(16)
	mask[2] = cookieByte(8)
	mask[3] = cookieByte(0)
	copy(mask[4:], id[:])
	for i := 0; i < 16; i++ {
		out[4+i] = v6[i] ^ mask[i]
	}
	return out
}
