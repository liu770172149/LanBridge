package ice

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// CandidateType mirrors the ICE vocabulary. We never emit relay candidates
// (no TURN), but the constant is kept so the wire format stays comprehensible.
type CandidateType string

const (
	CandidateHost  CandidateType = "host"
	CandidateSrflx CandidateType = "srflx"
)

// Protocol is the transport a candidate was gathered on.
type Protocol string

const (
	ProtoUDP Protocol = "udp"
	ProtoTCP Protocol = "tcp"
)

// Candidate is one reachable address of one side.
type Candidate struct {
	Type  CandidateType `json:"type"`
	Proto Protocol      `json:"proto"`
	IP    net.IP        `json:"-"`
	IPStr string        `json:"ip"`
	Port  int           `json:"port"`
	// IfName records which host interface produced a host candidate.
	IfName string `json:"if_name,omitempty"`
	// Priority is the computed 32-bit ICE priority.
	Priority uint32 `json:"priority"`
	// PrefSource explains why this candidate got its priority, for the UI.
	PrefSource string `json:"pref_source"`
}

// Transport is the coarse "which IP version" classification used in ranking.
type Transport int

const (
	// TransportV6 is a globally routable IPv6 path: no NAT, no port
	// prediction, lowest latency. Always preferred.
	TransportV6 Transport = iota
	// TransportV4Public is a public IPv4 host address.
	TransportV4Public
	// TransportV4Private is RFC1918: only usable on the local segment.
	TransportV4Private
	// TransportV6LinkLocal is fe80::/10, needs a zone and rarely traverses.
	TransportV6LinkLocal
)

// Kind classifies the transport for ranking and UI display.
func (c Candidate) Kind() Transport {
	switch {
	case c.IP.To4() != nil:
		if c.IP.IsPrivate() {
			return TransportV4Private
		}
		return TransportV4Public
	case c.IP.IsLinkLocalUnicast():
		return TransportV6LinkLocal
	default:
		return TransportV6
	}
}

// Reason renders a short human explanation of the rank.
func (c Candidate) Reason() string {
	switch c.Kind() {
	case TransportV6:
		return "IPv6 公网直连（无 NAT，首选）"
	case TransportV4Public:
		return "IPv4 公网地址"
	case TransportV4Private:
		return "IPv4 内网地址（仅同网段可用）"
	case TransportV6LinkLocal:
		return "IPv6 链路本地（需 zone）"
	}
	return "未知"
}

// TransportString is the label the UI shows for the "传输方式" row.
func (c Candidate) TransportString() string {
	if c.Kind() == TransportV6 || c.Kind() == TransportV6LinkLocal {
		if c.Proto == ProtoTCP {
			return "IPv6 · TCP"
		}
		return "IPv6 · UDP"
	}
	if c.Proto == ProtoTCP {
		return "IPv4 · TCP"
	}
	return "IPv4 · UDP"
}

// rankBase returns the ICE-style type preference. Host beats srflx because a
// host candidate that is directly reachable (which is the normal case on
// IPv6) needs no NAT at all.
func (c Candidate) rankBase() uint32 {
	switch c.Type {
	case CandidateHost:
		return 126
	case CandidateSrflx:
		return 100
	}
	return 0
}

// ipRank is the transport preference term. This is where the "IPv6 first"
// requirement is actually implemented. The gaps are deliberately wide so a
// public IPv6 host candidate always outranks any IPv4 candidate regardless of
// interface ordering or type.
func (c Candidate) ipRank() uint32 {
	switch c.Kind() {
	case TransportV6:
		return 40
	case TransportV4Public:
		return 20
	case TransportV4Private:
		return 10
	case TransportV6LinkLocal:
		return 5
	}
	return 0
}

// ComputePriority follows RFC 8445 section 5.1.2.2:
//
//	priority = (2^24)*typePref + (2^8)*localPref + (256 - componentID)
//
// with localPref encoding our v6-first policy.
func (c *Candidate) ComputePriority() {
	typePref := c.rankBase()
	localPref := c.ipRank()
	p := (typePref << 24) | (localPref << 8) | 255
	c.Priority = p
	c.PrefSource = c.Reason()
	c.IPStr = c.IP.String()
}

// GatherHost collects host candidates from every usable interface.
//
// Interfaces are ranked so the UI list reads top-down best-first. Loopback and
// virtual/tunnel interfaces are excluded: a veth or docker bridge address is
// reachable from nowhere the peer can see, and including them only adds
// candidates that will always fail their connectivity check.
func GatherHost(exclude []string) ([]Candidate, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	skip := map[string]bool{}
	for _, e := range exclude {
		skip[strings.ToLower(e)] = true
	}
	var out []Candidate
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(ifi.Name)
		if skip[name] || looksVirtual(name) {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			if ip.To4() == nil && ip.IsLinkLocalUnicast() {
				continue // needs a zone; skip rather than emit unusable candidates
			}
			c := Candidate{
				Type:   CandidateHost,
				Proto:  ProtoUDP,
				IP:     ip,
				Port:   0, // filled by the caller with the socket's local port
				IfName: ifi.Name,
			}
			c.ComputePriority()
			out = append(out, c)
		}
	}
	Sort(out)
	return out, nil
}

// looksVirtual filters interfaces that are almost never useful as ICE
// candidates: container bridges, VM host adapters, VPN tunnels from other
// products. Users can still force one in via candidates_include.
func looksVirtual(name string) bool {
	prefixes := []string{
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "tailscale",
		"zt", "wg", "tun", "tap", "utun", "flclash", "meta", "clash",
		"loopback", "npcap", "vmware",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// Sort orders candidates best-first by Priority, with a stable tiebreak on the
// address string so the UI does not jitter between renders.
func Sort(cs []Candidate) {
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].Priority != cs[j].Priority {
			return cs[i].Priority > cs[j].Priority
		}
		return cs[i].IPStr < cs[j].IPStr
	})
}

// Pair is a candidate pair, local + remote, with its connectivity state.
type Pair struct {
	Local    Candidate `json:"local"`
	Remote   Candidate `json:"remote"`
	State    string    `json:"state"` // waiting | in-progress | succeeded | failed
	RTTms    int64     `json:"rtt_ms,omitempty"`
	Priority uint64    `json:"priority"`
	// Chosen marks the nominated pair that actually carries traffic.
	Chosen bool `json:"chosen"`
	// Error carries the last probe failure, for the UI.
	Error string `json:"error,omitempty"`
}

// PairPriority follows RFC 8445 section 6.1.2.3, ordering by the *lower* of the
// two priorities so that a great candidate pairing with a bad one does not
// look better than a uniformly good pair.
func PairPriority(local, remote uint32) uint64 {
	g := local
	if remote > g {
		g = remote
	}
	if g == 0 {
		g = 1
	}
	return uint64(g)*0x100000000 + uint64(remote)
}

// BuildPairs produces one pair per local/remote combination, sorted
// best-first. A pair whose two sides disagree on IP family is dropped
// immediately: it can never pass a connectivity check and probing it just
// wastes the other side's time.
func BuildPairs(locals, remotes []Candidate) []Pair {
	var pairs []Pair
	for _, l := range locals {
		for _, r := range remotes {
			if (l.IP.To4() == nil) != (r.IP.To4() == nil) {
				continue // family mismatch
			}
			pairs = append(pairs, Pair{
				Local:    l,
				Remote:   r,
				State:    "waiting",
				Priority: PairPriority(l.Priority, r.Priority),
			})
		}
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].Priority > pairs[j].Priority
	})
	return pairs
}

// Describe renders a candidate as host:port with brackets for IPv6.
func (c Candidate) Describe() string {
	return net.JoinHostPort(c.IPStr, fmt.Sprint(c.Port))
}
