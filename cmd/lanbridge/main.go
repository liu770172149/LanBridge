// Command lanbridge bridges two local networks over an IPv6-first UDP tunnel.
//
// Typical use, from the operator's point of view:
//
//	# on A, the machine whose LAN you want to reach
//	lanbridge install --role hub
//	# -> prints an invite string
//
//	# on B
//	lanbridge join "<invite string from A>"
//
//	# then, from any browser on B (or any device on B's LAN)
//	http://192.168.41.5
//
// The control UI listens on loopback only. The candidate-exchange endpoint
// listens on the tunnel port, because the peer must be able to reach it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/liu770172149/LanBridge/internal/config"
	"github.com/liu770172149/LanBridge/internal/ice"
	"github.com/liu770172149/LanBridge/internal/invite"
	"github.com/liu770172149/LanBridge/internal/node"
	"github.com/liu770172149/LanBridge/internal/web"
)

var version = "0.1.0"

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "install":
			cmdInit(args[1:], true)
			return
		case "init":
			cmdInit(args[1:], false)
			return
		case "join":
			cmdJoin(args[1:])
			return
		case "status":
			cmdStatus(args[1:])
			return
		case "run":
			// Strip the subcommand token before parsing. flag.Parse stops at
			// the first non-flag argument, so handing it os.Args[1:] would stop
			// on the word "run" and silently drop every flag after it — the
			// node would then load the *default* config instead of the file the
			// operator named, which looks like "my settings were ignored".
			runDefault(args[1:])
			return
		case "version", "-v", "--version":
			fmt.Println("lanbridge", version)
			return
		case "help", "-h", "--help":
			usage()
			return
		}
	}
	runDefault(args[1:])
}

func usage() {
	fmt.Print(`LanBridge ` + version + ` — 跨平台局域网桥接

用法:
  lanbridge run                   启动节点（读取配置文件）
  lanbridge install --role hub    初始化为主控端并打印邀请串
  lanbridge install --role spoke  初始化为接入端（需 --hub/--secret/--session）
  lanbridge join "<邀请串>"        用主控端给出的邀请串一键接入
  lanbridge init --role hub       只写配置，不启动
  lanbridge status                打印当前配置 JSON
  lanbridge version

主控端 (A) 会把它的局域网共享出去；接入端 (B) 接入后，
在 B 的浏览器里直接输入 A 的局域网 IP 即可访问。

配置文件默认位置:
  Windows  %ProgramData%\lanbridge\config.json
  Linux    /etc/lanbridge/config.json   (容器内 /data/config.json)
可用 --config 覆盖。
`)
}

// ── paths ───────────────────────────────────────────────────────────────

func configPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if p := os.Getenv("LANBRIDGE_CONFIG"); p != "" {
		return p
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "/data/config.json"
	}
	if os.PathSeparator == '\\' {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "lanbridge", "config.json")
	}
	return "/etc/lanbridge/config.json"
}

// ── run ─────────────────────────────────────────────────────────────────

func runDefault(rawArgs []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "配置文件路径")
	webAddr := fs.String("web", "", "覆盖管理界面监听地址")
	_ = fs.Parse(rawArgs)

	path := configPath(*cfgPath)
	cfg, err := config.Load(path)
	if err != nil {
		fatalf("读取配置 %s 失败: %v", path, err)
	}
	if *webAddr != "" {
		cfg.WebAddr = *webAddr
	}

	n := node.New(cfg, path)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Two listeners with two audiences: signaling must be reachable by the
	// peer (authenticated by HMAC), the UI must not be reachable at all.
	go serveSignal(ctx, n, cancel)
	go serveWeb(cfg, n, cancel)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	done := make(chan error, 1)
	go func() { done <- n.Run(ctx) }()

	select {
	case <-sig:
		cancel()
		<-done
	case err := <-done:
		if err != nil {
			// A failure here is terminal: the process is a daemon, so printing
			// the reason and exiting non-zero is the only way an operator or a
			// service manager learns why the tunnel never came up.
			fmt.Fprintf(os.Stderr, "[lanbridge] 启动失败: %v\n", err)
			os.Exit(1)
		}
		// Run() returned cleanly with no shutdown requested, which happens when
		// the UI restarts the node after a role change: a replacement run loop
		// is already going. The process must outlive it — returning here would
		// tear down the listeners, including the very UI the operator used to
		// make the change, and the node would be unreachable until restarted by
		// hand.
		<-sig
		cancel()
	}
}

// serveSignal owns the peer-facing listener. It is deliberately dynamic:
//
//   - The handler resolves n.HubSignal() per request. Restart() mints a *new*
//     signal.Server on every role change, so a listener that captured the old
//     one at bind time would keep serving a dead object and the spoke's posts
//     would vanish into it — the hub would look connected while never learning
//     the peer's candidates.
//   - The port is only bound while this box is actually a hub. An idle box
//     binds it too, so the operator can flip to hub from the UI and be reachable
//     immediately; a spoke must not keep a listener open, because it has no
//     business accepting peer connections.
func serveSignal(ctx context.Context, n *node.Node, cancel context.CancelFunc) {
	var (
		srv  *http.Server
		addr string
	)
	stop := func() {
		if srv == nil {
			return
		}
		shutdownCtx, done := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutdownCtx)
		done()
		srv = nil
		addr = ""
	}
	defer stop()

	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}

		role := n.Config().Role
		want := role == config.RoleHub || role == config.RoleIdle
		if !want {
			stop()
			continue
		}
		if srv != nil {
			continue
		}

		cfg := n.Config()
		addr = fmt.Sprintf(":%d", cfg.ListenPort)
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			s := n.HubSignal()
			if s == nil {
				http.Error(w, "尚未就绪", http.StatusServiceUnavailable)
				return
			}
			s.Handler().ServeHTTP(w, r)
		})
		srv = &http.Server{Addr: addr, Handler: mux}
		fmt.Printf("[signal] 候选交换已监听 %s（供接入端连接）\n", addr)

		cur := srv
		go func() {
			if err := cur.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Printf("[signal] 监听失败: %v\n", err)
				cancel()
			}
		}()
	}
}

func serveWeb(cfg config.Config, n *node.Node, cancel context.CancelFunc) {
	s := &web.Server{Provider: &nodeProvider{n: n, cancel: cancel}}
	fmt.Printf("[web] 管理界面 http://%s\n", cfg.WebAddr)
	if err := http.ListenAndServe(cfg.WebAddr, s.Handler()); err != nil {
		fmt.Printf("[web] 监听失败: %v\n", err)
	}
}

// ── provider ────────────────────────────────────────────────────────────

type nodeProvider struct {
	n      *node.Node
	cancel context.CancelFunc
}

func (p *nodeProvider) Snapshot() web.Snapshot {
	st := p.n.Status()
	out := web.Snapshot{
		Role:      string(st.Role),
		NodeName:  st.NodeName,
		State:     string(st.State),
		Error:     st.Error,
		VirtualIP: st.VirtualIP,
		LANCIDRs:  st.LANCIDRs,
		Routes:    st.Routes,
		Interface: st.Interface,
		Secret:    st.Secret,
		Session:   st.Session,
		HubURL:    st.HubURL,
		MTU:       st.MTU,
		PreferV6:  st.PreferV6,
		Nominate:  st.ICEstats.Nominate,
	}
	// The hub URL baked into a config is the *peer's* address on a spoke, but
	// on a hub it is empty — the address to advertise depends on the current
	// link, so it is recomputed here rather than stored.
	if st.Role == config.RoleHub {
		live := p.n.Config()
		hubURL := fmt.Sprintf("http://%s:%d", guessOwnIP(), live.ListenPort)
		out.Invite = encodeInvite(invite.FromConfig(live, hubURL))
		out.SignalPort = live.ListenPort
	}
	out.Stats.SentBytes = st.VPNStats.SentBytes
	out.Stats.RecvBytes = st.VPNStats.RecvBytes
	out.Stats.SentPkts = st.VPNStats.SentPackets
	out.Stats.RecvPkts = st.VPNStats.RecvPackets
	out.Stats.Dropped = st.VPNStats.Dropped
	out.Stats.IdleMs = st.VPNStats.IdleMs

	for _, c := range st.Locals {
		out.Locals = append(out.Locals, candidateView(c))
	}
	for _, c := range st.Remotes {
		out.Remotes = append(out.Remotes, candidateView(c))
	}
	for _, pr := range st.Pairs {
		out.Pairs = append(out.Pairs, web.PairView{
			Local:     pr.Local.Describe(),
			Remote:    pr.Remote.Describe(),
			Transport: pr.Local.TransportString(),
			State:     pr.State,
			RTTms:     pr.RTTms,
			Chosen:    pr.Chosen,
			Error:     pr.Error,
			Priority:  pr.Priority,
		})
	}
	return out
}

func candidateView(c ice.Candidate) web.CandidateView {
	return web.CandidateView{
		Type:      string(c.Type),
		Addr:      c.Describe(),
		Transport: c.TransportString(),
		IfName:    c.IfName,
		Priority:  c.Priority,
		Reason:    c.Reason(),
	}
}

func (p *nodeProvider) SetRole(role, hubURL, secret, session string, routes []string) error {
	cfg := p.n.Config()
	if err := cfg.SetRole(config.Role(role), web.NormalizeHubURL(hubURL), secret, session, routes); err != nil {
		return err
	}
	return p.n.UpdateConfig(cfg)
}

// Restart stops the node and brings it back with the new config. The HTTP
// response is already flushed by the time this runs, so the browser keeps its
// connection while the tunnel flaps.
func (p *nodeProvider) Restart() error {
	return p.n.Restart()
}

// ── install / join ──────────────────────────────────────────────────────

func cmdInit(args []string, installed bool) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", "", "配置文件路径")
	role := fs.String("role", "hub", "hub 或 spoke")
	hub := fs.String("hub", "", "主控端地址（spoke）")
	secret := fs.String("secret", "", "共享密钥")
	session := fs.String("session", "", "会话标识")
	routes := fs.String("routes", "", "要桥接的网段，逗号分隔")
	mtu := fs.Int("mtu", config.DefaultMTU, "隧道 MTU")
	listen := fs.Int("listen", config.DefaultListenPort, "监听端口")
	webAddr := fs.String("web", "", "管理界面地址")
	_ = fs.Parse(args)

	path := configPath(*cfgPath)
	cfg := config.Default()
	cfg.Role = config.Role(*role)
	cfg.MTU = *mtu
	cfg.ListenPort = *listen
	if *webAddr != "" {
		cfg.WebAddr = *webAddr
	}
	cfg.HubURL = *hub
	cfg.Secret = *secret
	cfg.Session = *session
	if *routes != "" {
		for _, r := range strings.Split(*routes, ",") {
			if r = strings.TrimSpace(r); r != "" {
				cfg.RouteCIDRs = append(cfg.RouteCIDRs, r)
			}
		}
	}
	if cfg.Role == config.RoleHub {
		cfg.VIFAddr = "10.66.0.1/24"
	} else {
		cfg.VIFAddr = "10.66.0.2/24"
	}
	if err := cfg.Apply(); err != nil {
		fatalf("配置无效: %v", err)
	}
	if err := cfg.Save(path); err != nil {
		fatalf("写入配置失败: %v", err)
	}
	fmt.Printf("✔ 配置已写入 %s\n", path)
	// An idle box has no identity yet — it mints one when the operator picks a
	// role in the UI. Printing an invite string here would hand out a key and
	// session that are about to be discarded.
	if cfg.Role != config.RoleIdle {
		printInvite(cfg)
	} else {
		fmt.Println()
		fmt.Println("尚未选择角色。运行 `lanbridge run` 后打开 http://" + cfg.WebAddr + " 选择本机是主控端还是接入端。")
	}

	if installed {
		fmt.Println()
		fmt.Println("下一步：")
		fmt.Println("  · 以管理员/root 身份运行 `lanbridge run`")
		fmt.Println("  · 或注册为服务（deploy/ 目录下有 Windows 与 Docker 的安装脚本）")
		fmt.Printf("  · 打开 http://%s 查看状态\n", cfg.WebAddr)
	}
}

func cmdJoin(args []string) {
	// Manual scan instead of the flag package. Go's flag.Parse stops at the
	// first non-flag argument, and the invite token is exactly that, so
	// `join <token> --config <path>` would leave --config and the path glued
	// into the token. Accept the flag on either side of the token instead.
	cfgPath := ""
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config" || a == "-c":
			if i+1 < len(args) {
				cfgPath = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--config="):
			cfgPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-config="):
			cfgPath = strings.TrimPrefix(a, "-config=")
		default:
			positional = append(positional, a)
		}
	}
	if len(positional) == 0 {
		fatalf("用法: lanbridge join <邀请串> [--config 路径]")
	}
	inv, err := parseInvite(strings.Join(positional, " "))
	if err != nil {
		fatalf("邀请串无效: %v", err)
	}
	path := configPath(cfgPath)
	cfg, err := config.Load(path)
	if err != nil {
		cfg = config.Default()
	}
	cfg.Role = config.RoleSpoke
	cfg.VIFAddr = "10.66.0.2/24"
	cfg.HubURL = inv.HubURL
	cfg.Secret = inv.Secret
	cfg.Session = inv.Session
	if inv.Port > 0 {
		cfg.ListenPort = inv.Port
	}
	if len(inv.Routes) > 0 {
		cfg.RouteCIDRs = inv.Routes
	}
	if err := cfg.Apply(); err != nil {
		fatalf("配置无效: %v", err)
	}
	if err := cfg.Save(path); err != nil {
		fatalf("写入配置失败: %v", err)
	}
	fmt.Printf("✔ 已接入主控端 %s\n", inv.HubURL)
	fmt.Printf("  配置: %s\n", path)
	fmt.Println("  运行 `lanbridge run` 后，浏览器直接访问主控端的局域网 IP 即可。")
}

// printInvite renders the invite in a form a human can paste.
func printInvite(cfg config.Config) {
	inv := Invite{
		HubURL:  cfg.HubURL,
		Secret:  cfg.Secret,
		Session: cfg.Session,
		Port:    cfg.ListenPort,
		Routes:  cfg.RouteCIDRs,
	}
	if cfg.Role == config.RoleHub {
		inv.HubURL = fmt.Sprintf("http://%s:%d", guessOwnIP(), cfg.ListenPort)
	}
	fmt.Println()
	fmt.Println("── 邀请串（在另一台设备上执行）─────────────────────────")
	fmt.Printf("  lanbridge join %s\n", encodeInvite(inv))
	fmt.Println()
	fmt.Println("  或逐项填写:")
	fmt.Printf("    主控端地址 : %s\n", inv.HubURL)
	fmt.Printf("    密钥       : %s\n", inv.Secret)
	fmt.Printf("    会话标识   : %s\n", inv.Session)
	if len(inv.Routes) > 0 {
		fmt.Printf("    桥接网段   : %s\n", strings.Join(inv.Routes, ","))
	}
	fmt.Println("─────────────────────────────────────────────────────")
}

// guessOwnIP picks the address a peer is most likely to reach us on, preferring
// a global IPv6 address because that needs no NAT on the far side.
func guessOwnIP() string {
	cands, err := ice.GatherHost(nil)
	if err == nil {
		for _, c := range cands {
			if c.Kind() == ice.TransportV6 {
				return "[" + c.IPStr + "]"
			}
		}
		for _, c := range cands {
			if c.Kind() == ice.TransportV4Private || c.Kind() == ice.TransportV4Public {
				return c.IPStr
			}
		}
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, ifi := range ifaces {
			addrs, _ := ifi.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
					return ipn.IP.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

// cmdStatus prints the on-disk configuration. It accepts --config like every
// other subcommand; without it, an operator who used a custom path would read
// the default location's file and see a different node's identity (or nothing
// at all), which reads as "the install was lost".
func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", "", "配置文件路径")
	_ = fs.Parse(args)

	path := configPath(*cfgPath)
	// config.Load 在文件不存在时会回退到默认配置并假定 hub —— 那对 `run`
	// 是合理的首次启动行为，对 `status` 是撒谎：操作者问的是"这台机器现在
	// 是什么"，回答一个磁盘上根本不存在的身份会让他误以为已经装好了。
	if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
		fatalf("配置文件不存在: %s", path)
	}
	cfg, err := config.Load(path)
	if err != nil {
		fatalf("读取配置失败: %v", err)
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	fmt.Println(string(b))
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "✗ "+format+"\n", a...)
	os.Exit(1)
}

func sanitizeName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			b.WriteRune('-')
		}
	}
	if b.Len() == 0 {
		return "hub"
	}
	return b.String()
}
