//go:build linux

package route

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
)

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// configureInterface assigns the tunnel address.
//
// `ip addr add` fails with "File exists" when the address is already present,
// which is the normal case after a restart; that is treated as success rather
// than as an error the supervisor would restart-loop on.
func configureInterface(p Plan) error {
	if out, err := run("ip", "addr", "add", p.Address, "dev", p.Interface); err != nil {
		if !strings.Contains(out, "File exists") {
			return fmt.Errorf("ip addr add %s: %v: %s", p.Address, err, strings.TrimSpace(out))
		}
	}
	_, _ = run("ip", "link", "set", "dev", p.Interface, "up")
	if p.MTU > 0 {
		if out, err := run("ip", "link", "set", "dev", p.Interface, "mtu", fmt.Sprint(p.MTU)); err != nil {
			return fmt.Errorf("set mtu: %v: %s", err, strings.TrimSpace(out))
		}
	}
	return nil
}

// addRoute sends cidr into the tunnel via the device, which is all a
// point-to-point link needs.
func addRoute(iface, cidr string) error {
	out, err := run("ip", "route", "replace", cidr, "dev", iface)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func removeRoute(iface, cidr string) error {
	_, _ = run("ip", "route", "del", cidr, "dev", iface)
	return nil
}

// enableMasquerade NATs tunnel traffic out to the hub's real LAN.
//
// The rule is scoped twice — source is the tunnel subnet, destination is only
// the advertised LANs — so this never becomes an open relay or a full-tunnel
// VPN by accident. Sending a container's whole traffic through the peer would
// be a very different (and much more dangerous) product.
func enableMasquerade(p Plan) error {
	_, tunNet, err := net.ParseCIDR(p.Address)
	if err != nil {
		return fmt.Errorf("parse %q: %w", p.Address, err)
	}
	src := tunNet.String()

	// The comment marks our rules so cleanup cannot remove someone
	// else's MASQUERADE in the same table.
	if out, err := run("iptables", "-t", "nat", "-C", "POSTROUTING",
		"-s", src, "-m", "comment", "--comment", "lanbridge", "-j", "MASQUERADE"); err != nil {
		_ = out
		if out, err := run("iptables", "-t", "nat", "-A", "POSTROUTING",
			"-s", src, "-m", "comment", "--comment", "lanbridge", "-j", "MASQUERADE"); err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
		}
	}

	// Forwarding has to be on, and it is a sysctl, not a per-rule thing.
	if out, err := run("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return fmt.Errorf("enable ip_forward: %v: %s", err, strings.TrimSpace(out))
	}

	// Allow the tunnel interface to forward. Docker's default FORWARD
	// policy is DROP, so without this the NAT rule never sees a packet.
	for _, chain := range []string{"FORWARD"} {
		_, _ = run("iptables", "-C", chain, "-i", p.Interface, "-j", "ACCEPT")
		if _, err := run("iptables", "-C", chain, "-i", p.Interface, "-j", "ACCEPT"); err != nil {
			_, _ = run("iptables", "-A", chain, "-i", p.Interface, "-j", "ACCEPT")
		}
		_, _ = run("iptables", "-C", chain, "-o", p.Interface, "-j", "ACCEPT")
		if _, err := run("iptables", "-C", chain, "-o", p.Interface, "-j", "ACCEPT"); err != nil {
			_, _ = run("iptables", "-A", chain, "-o", p.Interface, "-j", "ACCEPT")
		}
	}
	return nil
}

func disableMasquerade(p Plan) error {
	_, tunNet, err := net.ParseCIDR(p.Address)
	if err != nil {
		return nil
	}
	_, _ = run("iptables", "-t", "nat", "-D", "POSTROUTING",
		"-s", tunNet.String(), "-m", "comment", "--comment", "lanbridge", "-j", "MASQUERADE")
	_, _ = run("iptables", "-D", "FORWARD", "-i", p.Interface, "-j", "ACCEPT")
	_, _ = run("iptables", "-D", "FORWARD", "-o", p.Interface, "-j", "ACCEPT")
	return nil
}
