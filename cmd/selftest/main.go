// Command selftest verifies the parts of LanBridge that can be exercised
// without administrator rights: the tunnel framing, the ICE agent's
// connectivity establishment, the signaling exchange, and the v6-first
// ranking policy.
//
// It exists because `go test` cannot run on this build host: the go command
// generates a `_testmain.go` into GOTMPDIR, and the DLP filter seals that file
// before the compiler reads it ("invalid UTF-8 encoding"). A normal `go build`
// produces no such generated source file, so this binary builds and runs
// everywhere — including here.
//
// Exit status is 0 only when every check passes.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/liu770172149/LanBridge/internal/config"
	"github.com/liu770172149/LanBridge/internal/ice"
	"github.com/liu770172149/LanBridge/internal/invite"
	"github.com/liu770172149/LanBridge/internal/signal"
	"github.com/liu770172149/LanBridge/internal/vpn"
)

var failures int

func check(name string, fn func() error) {
	if err := fn(); err != nil {
		failures++
		fmt.Printf("FAIL  %-42s %v\n", name, err)
		return
	}
	fmt.Printf("ok    %s\n", name)
}

func main() {
	fmt.Println("LanBridge 自检")
	fmt.Println("========================================")

	checkV6FirstPolicy()
	checkPairingDropsFamilyMismatch()
	checkFraming()
	checkMTUBoundary()
	checkConfigRoundTrip()
	checkInviteRoundTrip()
	checkSignaling()
	checkICELoopback()

	fmt.Println("========================================")
	if failures > 0 {
		fmt.Printf("自检失败：%d 项未通过\n", failures)
		os.Exit(1)
	}
	fmt.Println("全部通过")
}

// ── policy ──────────────────────────────────────────────────────────────

func checkV6FirstPolicy() {
	check("IPv6 候选优先级高于 IPv4", func() error {
		v6 := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("240e:b59:a95:2f00::1")}
		v6.ComputePriority()

		v4pub := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("8.8.8.8")}
		v4pub.ComputePriority()

		v4priv := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("192.168.41.5")}
		v4priv.ComputePriority()

		if !(v6.Priority > v4pub.Priority) {
			return fmt.Errorf("v6 %08x <= v4public %08x", v6.Priority, v4pub.Priority)
		}
		if !(v4pub.Priority > v4priv.Priority) {
			return fmt.Errorf("v4public %08x <= v4private %08x", v4pub.Priority, v4priv.Priority)
		}
		return nil
	})

	check("srflx 候选低于同族 host", func() error {
		h := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("240e::1")}
		h.ComputePriority()
		s := ice.Candidate{Type: ice.CandidateSrflx, Proto: ice.ProtoUDP, IP: net.ParseIP("240e::1")}
		s.ComputePriority()
		if h.Priority <= s.Priority {
			return fmt.Errorf("host %08x <= srflx %08x", h.Priority, s.Priority)
		}
		return nil
	})
}

func checkPairingDropsFamilyMismatch() {
	check("候选配对丢弃跨协议族组合", func() error {
		v6 := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("240e::1")}
		v6.ComputePriority()
		v4 := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("192.168.1.33")}
		v4.ComputePriority()

		pairs := ice.BuildPairs(
			[]ice.Candidate{v6, v4},
			[]ice.Candidate{v6, v4},
		)
		if len(pairs) != 2 {
			return fmt.Errorf("got %d pairs, want 2 (v6-v6 and v4-v4)", len(pairs))
		}
		for _, p := range pairs {
			if (p.Local.IP.To4() == nil) != (p.Remote.IP.To4() == nil) {
				return errors.New("cross-family pair survived")
			}
		}
		return nil
	})
}

// ── framing ─────────────────────────────────────────────────────────────

func checkFraming() {
	check("数据帧往返不丢字节", func() error {
		pkt := []byte{0x45, 0x00, 0x00, 0x28, 0xde, 0xad, 0xbe, 0xef, 0x40, 0x06}
		frame := vpn.EncodeData(pkt)
		if frame[0] != 0x01 {
			return fmt.Errorf("type byte = %#x, want 0x01", frame[0])
		}
		typ, body, err := vpn.Decode(frame)
		if err != nil {
			return err
		}
		if typ != 0x01 {
			return fmt.Errorf("decoded type = %#x", typ)
		}
		if !bytes.Equal(body, pkt) {
			return errors.New("payload mutated")
		}
		return nil
	})

	check("保活帧无载荷", func() error {
		typ, body, err := vpn.Decode(vpn.EncodeKeepalive())
		if err != nil {
			return err
		}
		if typ != 0x02 || len(body) != 0 {
			return fmt.Errorf("type=%#x len=%d", typ, len(body))
		}
		return nil
	})

	check("空帧被拒绝", func() error {
		if _, _, err := vpn.Decode(nil); err == nil {
			return errors.New("empty frame accepted")
		}
		return nil
	})
}

func checkMTUBoundary() {
	// Exercise the real guard. A test that re-derives the arithmetic cannot
	// catch a bug in the arithmetic; this calls the shipped function.
	check("超 MTU 报文被丢弃", func() error {
		const mtu = 1420
		buf := make([]byte, 0, 65535)

		if _, ok := vpn.FrameOutbound(make([]byte, mtu+1), mtu, buf); ok {
			return fmt.Errorf("packet of %d bytes accepted at mtu %d", mtu+1, mtu)
		}
		// The exact boundary must still pass: one byte of frame header plus a
		// payload of mtu-1 is exactly the budget.
		out, ok := vpn.FrameOutbound(make([]byte, mtu-1), mtu, buf)
		if !ok {
			return errors.New("payload of mtu-1 was rejected")
		}
		if len(out) != mtu {
			return fmt.Errorf("frame = %d bytes, want %d", len(out), mtu)
		}
		return nil
	})

	check("MTU 边界内的帧可被解回", func() error {
		const mtu = 1280 // the IPv6 floor, the worst case an operator can pick
		payload := make([]byte, mtu-1)
		for i := range payload {
			payload[i] = byte(i)
		}
		out, ok := vpn.FrameOutbound(payload, mtu, make([]byte, 0, 65535))
		if !ok {
			return errors.New("boundary payload rejected")
		}
		typ, body, err := vpn.Decode(out)
		if err != nil {
			return err
		}
		if typ != 1 {
			return fmt.Errorf("frame type = %d", typ)
		}
		if !bytes.Equal(body, payload) {
			return errors.New("payload changed across frame/decode")
		}
		return nil
	})
}

// ── config ──────────────────────────────────────────────────────────────

func checkConfigRoundTrip() {
	check("配置写入/读回一致", func() error {
		dir, err := os.MkdirTemp("", "lanbridge-selftest")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		path := dir + "/config.json"

		cfg := config.Default()
		cfg.Role = config.RoleHub
		cfg.RouteCIDRs = []string{"192.168.41.0/24"}
		cfg.NodeName = "selftest"
		cfg.AutoStart = false
		if err := cfg.Apply(); err != nil {
			return err
		}
		if cfg.Secret == "" || cfg.Session == "" {
			return errors.New("hub did not generate secret/session")
		}
		if err := cfg.Save(path); err != nil {
			return err
		}

		back, err := config.Load(path)
		if err != nil {
			return err
		}
		if back.Role != config.RoleHub || back.Secret != cfg.Secret || back.Session != cfg.Session {
			return errors.New("round-trip lost identity fields")
		}
		if len(back.RouteCIDRs) != 1 || back.RouteCIDRs[0] != "192.168.41.0/24" {
			return fmt.Errorf("routes = %v", back.RouteCIDRs)
		}
		if back.VirtualIP() != "10.66.0.1" {
			return fmt.Errorf("hub virtual ip = %s, want 10.66.0.1", back.VirtualIP())
		}
		return nil
	})

	check("接入端缺参数时报错", func() error {
		cfg := config.Default()
		cfg.Role = config.RoleSpoke
		cfg.HubURL = ""
		cfg.Secret = ""
		cfg.Session = ""
		if err := cfg.Apply(); err == nil {
			return errors.New("spoke with no hub parameters was accepted")
		}
		return nil
	})

	check("MTU 被钳制在 IPv6 下限之上", func() error {
		cfg := config.Default()
		cfg.Role = config.RoleHub
		cfg.MTU = 100 // below the RFC 8200 minimum of 1280
		if err := cfg.Apply(); err != nil {
			return err
		}
		if cfg.MTU < 1280 {
			return fmt.Errorf("mtu = %d, want >= 1280", cfg.MTU)
		}
		return nil
	})

	// The operator can flip A and B roles from the UI at any time. Two rules
	// have to hold or the tunnel silently never converges.
	check("切换主控端时重新生成身份", func() error {
		hub := config.Default()
		hub.Role = config.RoleHub
		hub.NodeName = "selftest"
		if err := hub.Apply(); err != nil {
			return err
		}
		oldSecret, oldSession := hub.Secret, hub.Session

		// A spoke config carries the *other* node's secret and session.
		spoke := hub
		if err := spoke.SetRole(config.RoleSpoke, "http://127.0.0.1:47821", "aa11", "PEER-1", nil); err != nil {
			return err
		}
		if spoke.Secret != "aa11" || spoke.Session != "PEER-1" {
			return fmt.Errorf("spoke did not adopt peer identity: %s/%s", spoke.Secret, spoke.Session)
		}
		if spoke.VirtualIP() != "10.66.0.2" {
			return fmt.Errorf("spoke virtual ip = %s", spoke.VirtualIP())
		}

		// Becoming a hub again must not keep PEER-1.
		if err := spoke.SetRole(config.RoleHub, "", "", "", []string{"192.168.41.0/24"}); err != nil {
			return err
		}
		if spoke.Secret == "" || spoke.Secret == "aa11" {
			return errors.New("hub kept the inherited secret")
		}
		if spoke.Session == "" || spoke.Session == "PEER-1" {
			return errors.New("hub kept the inherited session")
		}
		if spoke.Secret == oldSecret || spoke.Session == oldSession {
			return errors.New("hub reused a previously minted identity")
		}
		if spoke.VirtualIP() != "10.66.0.1" {
			return fmt.Errorf("hub virtual ip = %s", spoke.VirtualIP())
		}
		return nil
	})

	// Reconfiguring a box that is already hub must keep its identity, otherwise
	// the invite string an operator already copied to the other machine dies.
	check("已是主控端时改配置保留身份", func() error {
		cfg := config.Default()
		cfg.Role = config.RoleHub
		cfg.NodeName = "selftest"
		if err := cfg.Apply(); err != nil {
			return err
		}
		secret, session := cfg.Secret, cfg.Session
		if err := cfg.SetRole(config.RoleHub, "", "", "", []string{"192.168.41.0/24", "10.0.0.0/8"}); err != nil {
			return err
		}
		if cfg.Secret != secret || cfg.Session != session {
			return errors.New("reconfiguring a hub minted a new identity, invalidating issued invites")
		}
		if len(cfg.RouteCIDRs) != 2 {
			return fmt.Errorf("routes = %v", cfg.RouteCIDRs)
		}
		return nil
	})
}

// ── invite ──────────────────────────────────────────────────────────────

// The invite is the single artifact an operator carries between machines, and
// the UI now renders it too. A silent encoding drift here means every fresh
// install fails at exactly the step the user cannot debug.
func checkInviteRoundTrip() {
	check("邀请串编码/解析往返", func() error {
		hub := config.Default()
		hub.Role = config.RoleHub
		hub.NodeName = "selftest"
		hub.RouteCIDRs = []string{"192.168.41.0/24"}
		if err := hub.Apply(); err != nil {
			return err
		}
		inv := invite.FromConfig(hub, "http://[240e:b59::18ab]:47821")
		tok := invite.Encode(inv)
		if !strings.HasPrefix(tok, "lb1_") {
			return fmt.Errorf("token = %q", tok)
		}
		back, err := invite.Parse(tok)
		if err != nil {
			return err
		}
		if back.HubURL != inv.HubURL || back.Secret != inv.Secret || back.Session != inv.Session {
			return errors.New("round-trip lost identity")
		}
		if back.Port != 47821 {
			return fmt.Errorf("port = %d", back.Port)
		}
		if len(back.Routes) != 1 || back.Routes[0] != "192.168.41.0/24" {
			return fmt.Errorf("routes = %v", back.Routes)
		}
		return nil
	})

	check("邀请串容忍粘贴噪声", func() error {
		hub := config.Default()
		hub.Role = config.RoleHub
		hub.NodeName = "selftest"
		if err := hub.Apply(); err != nil {
			return err
		}
		tok := invite.Encode(invite.FromConfig(hub, "http://1.2.3.4:47821"))

		// Quoted, padded, whitespace-wrapped, and bare (no prefix) forms all
		// show up in real chat pastes and shell round-trips.
		for _, variant := range []string{
			"  " + tok + "\n",
			`"` + tok + `"`,
			strings.TrimPrefix(tok, "lb1_"),
		} {
			if _, err := invite.Parse(variant); err != nil {
				return fmt.Errorf("%q: %w", variant[:12], err)
			}
		}
		return nil
	})

	check("损坏的邀请串被拒绝", func() error {
		for _, bad := range []string{"", "lb1_", "lb1_!!!!", "lb1_YWJj"} {
			if _, err := invite.Parse(bad); err == nil {
				return fmt.Errorf("%q accepted", bad)
			}
		}
		return nil
	})
}

// ── signaling ───────────────────────────────────────────────────────────

func checkSignaling() {
	check("信令交换：双方互相看到候选", func() error {
		secret := "0123456789abcdef0123456789abcdef"
		srv := signal.NewServer(secret)
		ts := &http.Server{Handler: srv.Handler()}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer ln.Close()
		go ts.Serve(ln)
		defer ts.Shutdown(context.Background())

		base := "http://" + ln.Addr().String()
		const session = "selftest-session"

		hub := signal.NewClient(base, secret, session, "hub", "A-主控端")
		spoke := signal.NewClient(base, secret, session, "spoke", "B-接入端")

		cand := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("192.168.41.5"), Port: 47821}
		cand.ComputePriority()

		// The hub publishes first; the spoke's first exchange should carry it
		// back in the same round trip only after the hub has posted. Mirror the
		// real order: both post, then both read.
		if _, err := hub.Exchange([]ice.Candidate{cand}, true); err != nil {
			return fmt.Errorf("hub exchange: %w", err)
		}
		got, err := spoke.Exchange([]ice.Candidate{cand}, true)
		if err != nil {
			return fmt.Errorf("spoke exchange: %w", err)
		}
		if got == nil || got.Role != "hub" {
			return errors.New("spoke did not receive the hub's message")
		}
		if len(got.Candidates) != 1 || got.Candidates[0].IPStr != "192.168.41.5" {
			return fmt.Errorf("hub candidates = %+v", got.Candidates)
		}

		// Now the hub polls once more and must see the spoke.
		peer, err := hub.Exchange([]ice.Candidate{cand}, true)
		if err != nil {
			return fmt.Errorf("hub second exchange: %w", err)
		}
		if peer == nil || peer.Role != "spoke" {
			return errors.New("hub did not receive the spoke's message")
		}
		return nil
	})

	check("信令拒绝错误密钥", func() error {
		secret := "0123456789abcdef0123456789abcdef"
		srv := signal.NewServer(secret)
		ts := &http.Server{Handler: srv.Handler()}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer ln.Close()
		go ts.Serve(ln)
		defer ts.Shutdown(context.Background())

		bad := signal.NewClient("http://"+ln.Addr().String(), "ffffffffffffffffffffffffffffffff",
			"selftest-session", "spoke", "冒名者")
		if _, err := bad.Exchange(nil, true); err == nil {
			return errors.New("wrong secret was accepted")
		}
		return nil
	})
}

// ── ICE over loopback ───────────────────────────────────────────────────

func checkICELoopback() {
	check("ICE 收敛并双向传数据（回环）", func() error {
		mk := func() ([]ice.Candidate, error) {
			c := ice.Candidate{
				Type:  ice.CandidateHost,
				Proto: ice.ProtoUDP,
				IP:    net.ParseIP("127.0.0.1"),
			}
			c.ComputePriority()
			return []ice.Candidate{c}, nil
		}

		localsA, err := mk()
		if err != nil {
			return err
		}
		localsB, err := mk()
		if err != nil {
			return err
		}

		a, err := ice.Bind(localsA)
		if err != nil {
			return fmt.Errorf("bind A: %w", err)
		}
		defer a.Stop()
		b, err := ice.Bind(localsB)
		if err != nil {
			return fmt.Errorf("bind B: %w", err)
		}
		defer b.Stop()

		a.SetRemotes(b.Locals())
		b.SetRemotes(a.Locals())

		gotA := make(chan []byte, 4)
		gotB := make(chan []byte, 4)
		a.OnPayload = func(d []byte) { gotA <- append([]byte(nil), d...) }
		b.OnPayload = func(d []byte) { gotB <- append([]byte(nil), d...) }

		go a.Start()
		go b.Start()

		if err := waitChosen(a, 6*time.Second); err != nil {
			return fmt.Errorf("A 未完成提名: %w", err)
		}
		if err := waitChosen(b, 6*time.Second); err != nil {
			return fmt.Errorf("B 未完成提名: %w", err)
		}

		if err := a.Send([]byte("ping-from-A")); err != nil {
			return fmt.Errorf("A send: %w", err)
		}
		if err := b.Send([]byte("pong-from-B")); err != nil {
			return fmt.Errorf("B send: %w", err)
		}

		for name, ch := range map[string]chan []byte{"B 收到 A": gotB, "A 收到 B": gotA} {
			select {
			case p := <-ch:
				if len(p) == 0 {
					return fmt.Errorf("%s：空载荷", name)
				}
			case <-time.After(3 * time.Second):
				return fmt.Errorf("%s：3 秒内未收到数据", name)
			}
		}

		pa, ok := a.Chosen()
		if !ok {
			return errors.New("A 提名丢失")
		}
		fmt.Printf("      A->B 通道: RTT=%dms 对端=%s\n", pa.RTTms, pa.Remote.Describe())
		return nil
	})

	check("未提名时 Send 返回明确错误", func() error {
		c := ice.Candidate{Type: ice.CandidateHost, Proto: ice.ProtoUDP, IP: net.ParseIP("127.0.0.1")}
		c.ComputePriority()
		ag, err := ice.Bind([]ice.Candidate{c})
		if err != nil {
			return err
		}
		defer ag.Stop()
		if err := ag.Send([]byte("x")); !errors.Is(err, ice.ErrNotNominated) {
			return fmt.Errorf("err = %v, want ErrNotNominated", err)
		}
		return nil
	})
}

func waitChosen(a *ice.Agent, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, ok := a.Chosen(); ok {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("超时")
}

var _ = json.Marshal
var _ = io.Discard
