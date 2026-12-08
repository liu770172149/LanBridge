// Package node wires the pieces together: detect the local LAN, gather ICE
// candidates, converge on a path with the peer, bring up the virtual
// interface, and install routes.
//
// The orchestrator lives in its own package so both the CLI and the web UI
// drive the same state machine instead of duplicating the sequencing. The
// ordering below is load-bearing and commented where it is.
package node

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/liu770172149/LanBridge/internal/config"
	"github.com/liu770172149/LanBridge/internal/ice"
	"github.com/liu770172149/LanBridge/internal/route"
	"github.com/liu770172149/LanBridge/internal/signal"
	"github.com/liu770172149/LanBridge/internal/tun"
	"github.com/liu770172149/LanBridge/internal/vpn"
)

// State is the lifecycle of a running node.
type State string

const (
	StateStopped   State = "stopped"
	StateIdle      State = "idle"      // installed, no role chosen yet
	StateGathering State = "gathering" // enumerating interfaces + STUN
	StateSignaling State = "signaling" // exchanging candidates
	StateProbing   State = "probing"   // ICE connectivity checks
	StateConnected State = "connected" // nominated, tunnel live
	StateError     State = "error"
)

// Node is one running instance, safe to query from the UI while it runs.
type Node struct {
	mu      sync.RWMutex
	cfg     config.Config
	cfgPath string
	state   State
	errMsg  string
	since   time.Time

	agent *ice.Agent
	eng   *vpn.Engine
	plan  route.Plan

	lanCIDRs  []string
	peerName  string
	peerCands []ice.Candidate

	// hubSignal is the hub's candidate exchange endpoint. It is served on
	// ListenPort, deliberately on a different listener from the UI: the UI
	// can rewrite routes and must stay on loopback, while the spoke has to
	// reach this from the network.
	hubSignal *signal.Server

	cancel context.CancelFunc

	// OnChange is invoked on every state transition so the web layer can
	// recompute a snapshot immediately instead of waiting for its poll.
	OnChange func()
}

// New creates a node. cfgPath is where UI-driven changes persist.
func New(cfg config.Config, cfgPath string) *Node {
	return &Node{cfg: cfg, cfgPath: cfgPath, state: StateStopped, since: time.Now()}
}

// Config returns a copy of the current config.
func (n *Node) Config() config.Config {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.cfg
}

// UpdateConfig validates and persists a new config. Restarting is the
// caller's job because the UI wants to answer the HTTP request first.
func (n *Node) UpdateConfig(cfg config.Config) error {
	if err := cfg.Apply(); err != nil {
		return err
	}
	if err := cfg.Save(n.cfgPath); err != nil {
		return err
	}
	n.mu.Lock()
	n.cfg = cfg
	n.mu.Unlock()
	return nil
}

func (n *Node) setState(s State, errMsg string) {
	n.mu.Lock()
	n.state = s
	n.errMsg = errMsg
	n.since = time.Now()
	cb := n.OnChange
	n.mu.Unlock()
	if cb != nil {
		cb()
	}
}

// Status is the JSON shape the UI polls.
type Status struct {
	State     State           `json:"state"`
	Error     string          `json:"error,omitempty"`
	SinceMs   int64           `json:"since_ms"`
	Role      config.Role     `json:"role"`
	NodeName  string          `json:"node_name"`
	VirtualIP string          `json:"virtual_ip"`
	LANCIDRs  []string        `json:"lan_cidrs"`
	PeerName  string          `json:"peer_name,omitempty"`
	Locals    []ice.Candidate `json:"locals"`
	Remotes   []ice.Candidate `json:"remotes"`
	Pairs     []ice.Pair      `json:"pairs"`
	ICEstats  ice.Stats       `json:"ice_stats"`
	VPNStats  vpn.Stats       `json:"vpn_stats"`
	Routes    []string        `json:"routes"`
	Interface string          `json:"interface"`
	Secret    string          `json:"secret,omitempty"`
	Session   string          `json:"session,omitempty"`
	HubURL    string          `json:"hub_url,omitempty"`
	MTU       int             `json:"mtu"`
	PreferV6  bool            `json:"prefer_v6"`
}

// Status snapshots everything the UI shows.
func (n *Node) Status() Status {
	n.mu.RLock()
	cfg := n.cfg
	st := Status{
		State:     n.state,
		Error:     n.errMsg,
		SinceMs:   time.Since(n.since).Milliseconds(),
		Role:      cfg.Role,
		NodeName:  cfg.NodeName,
		VirtualIP: cfg.VirtualIP(),
		LANCIDRs:  append([]string(nil), n.lanCIDRs...),
		PeerName:  n.peerName,
		Remotes:   append([]ice.Candidate(nil), n.peerCands...),
		Routes:    append([]string(nil), n.plan.AddRoutes...),
		Interface: cfg.InterfaceName,
		MTU:       cfg.MTU,
		PreferV6:  cfg.PreferV6,
		HubURL:    cfg.HubURL,
		Session:   cfg.Session,
		Secret:    cfg.Secret,
	}
	ag := n.agent
	eng := n.eng
	n.mu.RUnlock()

	if ag != nil {
		st.Locals = ag.Locals()
		st.Pairs = ag.Pairs()
		st.ICEstats = ag.Stats()
	}
	if eng != nil {
		st.VPNStats = eng.Stats()
	}
	return st
}

// Run brings the node up and blocks until ctx is cancelled.
func (n *Node) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	n.mu.Lock()
	n.cancel = cancel
	n.mu.Unlock()

	err := n.run(ctx)
	// Read the context state BEFORE cancelling it. Cancelling first would
	// make ctx.Err() non-nil for every exit path, which silently reclassified
	// real startup failures as an ordinary stop and let the daemon exit 0
	// with nothing on stderr — exactly the wrong behaviour for a service.
	cancelled := ctx.Err() != nil
	cancel()
	if err != nil && !cancelled {
		n.setState(StateError, err.Error())
		return err
	}
	n.setState(StateStopped, "")
	return nil
}

// Stop cancels a running node.
func (n *Node) Stop() {
	n.mu.RLock()
	c := n.cancel
	n.mu.RUnlock()
	if c != nil {
		c()
	}
}

// Restart tears the node down and brings it back with whatever config is now
// on disk. It is what the UI calls after the operator switches which machine
// is the 主控端 — a role change rewrites the virtual address, the routing
// policy and the signaling direction all at once, so a full rebuild is both
// simpler and safer than patching live state.
func (n *Node) Restart() error {
	cfg := n.Config()
	if err := cfg.Apply(); err != nil {
		return err
	}

	n.Stop()

	// Wait for the old run loop to release the device and the sockets before
	// the new one binds the same port. StateIdle counts as released: an idle
	// node holds no device and no sockets, it is only waiting for a role.
	deadline := time.Now().Add(10 * time.Second)
waitRelease:
	for time.Now().Before(deadline) {
		switch n.stateFor() {
		case StateStopped, StateError, StateIdle:
			break waitRelease
		}
		time.Sleep(50 * time.Millisecond)
	}

	n.mu.Lock()
	n.agent = nil
	n.eng = nil
	n.hubSignal = nil
	n.peerName = ""
	n.peerCands = nil
	n.mu.Unlock()

	go func() {
		if err := n.Run(context.Background()); err != nil {
			log.Printf("重启后启动失败: %v", err)
		}
	}()
	return nil
}

func (n *Node) run(ctx context.Context) error {
	cfg := n.Config()
	if cfg.Role == config.RoleIdle {
		// Installed but no role chosen. This is a normal resting state, not a
		// failure: the whole point of the idle role is that the operator picks
		// 主控端 or 接入端 later, from the UI. Exiting here would take that UI
		// down and leave no way to make the choice.
		n.setState(StateIdle, "")
		<-ctx.Done()
		return nil
	}

	n.setState(StateGathering, "")

	// Ordering matters: the LAN must be detected BEFORE the tunnel
	// interface exists. Otherwise 10.66.0.1 would show up in our own
	// candidate list and we would advertise an address that only resolves
	// inside the tunnel.
	lanCIDRs := detectLAN(cfg.InterfaceName)
	n.mu.Lock()
	n.lanCIDRs = lanCIDRs
	n.mu.Unlock()

	// The hub advertises the LANs it owns; a spoke mirrors those into its
	// own routing table. Auto-detection fills the gap when the operator
	// left the field empty, which is the common case.
	sharedCIDRs := cfg.RouteCIDRs
	if cfg.Role == config.RoleHub && len(sharedCIDRs) == 0 {
		for _, c := range lanCIDRs {
			if isPrivateV4(c) {
				sharedCIDRs = append(sharedCIDRs, c)
			}
		}
	}

	cands, err := gatherAll(cfg)
	if err != nil {
		return err
	}

	agent, err := ice.Bind(cands)
	if err != nil {
		return fmt.Errorf("绑定本地 UDP 端口失败: %w", err)
	}
	n.mu.Lock()
	n.agent = agent
	n.mu.Unlock()
	defer agent.Stop()

	agent.OnState = func() { syncConnected(n) }

	// The TUN device is created before signaling so that a failure here
	// (missing admin rights, missing wintun.dll) surfaces immediately
	// rather than after a successful-looking handshake.
	if err := n.bringUpInterface(ctx, cfg, agent, sharedCIDRs); err != nil {
		return err
	}

	go agent.Start()

	switch cfg.Role {
	case config.RoleHub:
		go n.hubLoop(ctx, cfg, agent, sharedCIDRs)
	case config.RoleSpoke:
		go n.spokeLoop(ctx, cfg, agent)
	}

	<-ctx.Done()
	if n.eng != nil {
		_ = n.eng.Close()
	}
	return nil
}

// bringUpInterface creates the TUN device, assigns the address, applies routes
// and starts the packet engine.
func (n *Node) bringUpInterface(ctx context.Context, cfg config.Config, agent *ice.Agent, sharedCIDRs []string) error {
	dev, err := tun.Open(tun.Config{
		Name:       cfg.InterfaceName,
		MTU:        cfg.MTU,
		WintunPath: cfg.WintunDir,
	})
	if err != nil {
		return fmt.Errorf("创建虚拟网卡失败: %w", err)
	}

	// Asymmetry by design: the hub NATs spoke traffic onto its physical
	// LAN; the spoke only installs routes. That is what makes "browse A's
	// LAN from B" work without touching B's router.
	plan := route.Plan{
		Interface:  cfg.InterfaceName,
		Address:    cfg.VIFAddr,
		MTU:        cfg.MTU,
		Masquerade: cfg.Role == config.RoleHub,
	}
	if cfg.Role == config.RoleSpoke {
		plan.AddRoutes = append([]string(nil), cfg.RouteCIDRs...)
	}

	if err := route.Apply(plan); err != nil {
		_ = dev.Close()
		return fmt.Errorf("配置网卡失败（Windows 需管理员权限，Linux 需 CAP_NET_ADMIN）: %w", err)
	}
	n.mu.Lock()
	n.plan = plan
	n.mu.Unlock()

	eng := vpn.New(agent, dev)
	eng.OnError = func(e error) { n.setState(StateError, e.Error()) }
	n.mu.Lock()
	n.eng = eng
	n.mu.Unlock()

	go eng.Start()
	return nil
}

// hubLoop publishes our candidates and watches for the spoke.
//
// The hub never dials out. It re-publishes every 20 s because a v6 privacy
// address can rotate under us, and it adopts whatever the spoke last posted.
func (n *Node) hubLoop(ctx context.Context, cfg config.Config, agent *ice.Agent, sharedCIDRs []string) {
	srv := signal.NewServer(cfg.Secret)
	n.mu.Lock()
	n.hubSignal = srv
	n.mu.Unlock()

	// Reannounce our candidate set. The HTTP handler on the same server
	// receives the spoke's posts; we only read the resulting slot.
	publish := func() {
		locals := agent.Locals()
		srv.Publish(signal.Message{
			Session:     cfg.Session,
			Role:        "hub",
			Candidates:  locals,
			NodeName:    cfg.NodeName,
			WantV6First: cfg.PreferV6,
			Version:     signal.ProtocolVersion,
			TS:          time.Now().Unix(),
		})
	}
	publish()

	n.setState(StateSignaling, "")

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	republish := time.NewTicker(20 * time.Second)
	defer republish.Stop()

	var lastSig string
	for {
		select {
		case <-ctx.Done():
			return
		case <-republish.C:
			publish()
		case <-tick.C:
			peer := srv.Peer(cfg.Session, "hub")
			if peer == nil || len(peer.Candidates) == 0 {
				continue
			}
			sig := signature(peer.Candidates)
			if sig == lastSig {
				continue
			}
			lastSig = sig

			remotes := append([]ice.Candidate(nil), peer.Candidates...)
			applyPreference(remotes, cfg.PreferV6)
			ice.Sort(remotes)

			n.mu.Lock()
			n.peerName = peer.NodeName
			n.peerCands = remotes
			n.mu.Unlock()

			agent.SetRemotes(remotes)
			n.setState(StateProbing, "")
		}
	}
}

// spokeLoop posts our candidates to the hub and adopts the hub's set.
//
// The retry is unbounded with a capped backoff on purpose: a laptop that wakes
// from sleep, or a container that restarts, should reconnect without anyone
// touching it.
func (n *Node) spokeLoop(ctx context.Context, cfg config.Config, agent *ice.Agent) {
	client := signal.NewClient(cfg.HubURL, cfg.Secret, cfg.Session, "spoke", cfg.NodeName)
	backoff := time.Second
	var lastSig string

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		if n.stateFor() != StateProbing && n.stateFor() != StateConnected {
			n.setState(StateSignaling, "")
		}

		locals := agent.Locals()
		peer, err := client.Exchange(locals, cfg.PreferV6)
		if err != nil {
			n.setState(StateSignaling, err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 15*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second

		if peer != nil && len(peer.Candidates) > 0 {
			sig := signature(peer.Candidates)
			if sig != lastSig {
				lastSig = sig

				remotes := append([]ice.Candidate(nil), peer.Candidates...)
				applyPreference(remotes, cfg.PreferV6)
				ice.Sort(remotes)

				n.mu.Lock()
				n.peerName = peer.NodeName
				n.peerCands = remotes
				n.mu.Unlock()

				agent.SetRemotes(remotes)
				n.setState(StateProbing, "")
			}
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
	}
}

func (n *Node) stateFor() State {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.state
}

// syncConnected promotes the state machine once ICE nominates a pair.
func syncConnected(n *Node) {
	n.mu.RLock()
	ag := n.agent
	n.mu.RUnlock()
	if ag == nil {
		return
	}
	if _, ok := ag.Chosen(); ok {
		if n.stateFor() != StateConnected {
			n.setState(StateConnected, "")
		}
	}
}

// hubSignal is the hub's signaling server, exposed so the web layer can mount
// its HTTP handler. Null on a spoke.
func (n *Node) HubSignal() *signal.Server {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.hubSignal
}

// gatherAll enumerates host candidates and adds a reflexive one when we are
// behind NAT.
func gatherAll(cfg config.Config) ([]ice.Candidate, error) {
	cands, err := ice.GatherHost([]string{cfg.InterfaceName, "lo", "lo0"})
	if err != nil {
		return nil, fmt.Errorf("枚举网卡失败: %w", err)
	}
	if len(cands) == 0 {
		return nil, fmt.Errorf("没有找到可用的网卡地址；如果运行在容器里，请确认已附加网络")
	}

	// STUN is best-effort: on a global IPv6 address there is nothing to
	// learn, and a blocked STUN server must never prevent two machines on
	// the same segment from connecting.
	if srflx := discoverReflexive(cfg); srflx != nil {
		cands = append(cands, *srflx...)
	}

	applyPreference(cands, cfg.PreferV6)
	ice.Sort(cands)
	return cands, nil
}

// applyPreference rewrites priorities so the operator's v6-first choice is
// actually reflected in nomination order.
func applyPreference(cands []ice.Candidate, preferV6 bool) {
	for i := range cands {
		c := &cands[i]
		if preferV6 {
			c.ComputePriority()
			continue
		}
		base := uint32(126)
		if c.Type == ice.CandidateSrflx {
			base = 100
		}
		var ipr uint32 = 40
		switch c.Kind() {
		case ice.TransportV4Public:
			ipr = 45
		case ice.TransportV4Private:
			ipr = 42
		case ice.TransportV6:
			ipr = 20
		case ice.TransportV6LinkLocal:
			ipr = 5
		}
		c.Priority = (base << 24) | (ipr << 8) | 255
		c.IPStr = c.IP.String()
		c.PrefSource = c.Reason()
	}
}

// discoverReflexive learns the public address via STUN.
func discoverReflexive(cfg config.Config) *[]ice.Candidate {
	servers := cfg.StunServers
	if len(servers) == 0 {
		servers = []string{
			"stun.cloudflare.com:3478",
			"stun.l.google.com:19302",
		}
	}
	for _, srv := range servers {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			continue
		}
		ip, port, err := ice.Discover(conn, srv, 2*time.Second)
		conn.Close()
		if err != nil || ip == nil {
			continue
		}
		c := ice.Candidate{Type: ice.CandidateSrflx, Proto: ice.ProtoUDP, IP: ip, Port: port}
		c.ComputePriority()
		out := []ice.Candidate{c}
		return &out
	}
	return nil
}

// detectLAN finds the physical IPv4 LANs of this host, excluding the tunnel
// interface and loopback.
func detectLAN(ifaceName string) []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.EqualFold(ifi.Name, ifaceName) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			if ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, ipn.String())
		}
	}
	sort.Strings(out)
	return out
}

func isPrivateV4(cidr string) bool {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return ip.IsPrivate()
}

// signature collapses a candidate set to a comparable string so the loops can
// skip redundant work (SetRemotes rebuilds the whole pair table and re-probes).
func signature(cs []ice.Candidate) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, string(c.Type)+"|"+c.Describe())
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
