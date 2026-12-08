//go:build windows

package route

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
)

// hiddenExec runs a console program without flashing a window. A VPN service
// that pops a cmd box every time it reconfigures routes looks like malware to
// the user, so this detail matters for trust.
func hiddenExec(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// configureInterface assigns the tunnel address and MTU.
//
// netsh is used instead of the IP Helper API because it needs no cgo, works
// identically on Server and Client SKUs, and the exit code plus text output is
// enough to detect the "already exists" case we hit on restart.
func configureInterface(p Plan) error {
	// "address" with an existing value is an error, so delete first. A
	// nonexistent address makes the delete fail, which we ignore.
	_, _ = hiddenExec("netsh", "interface", "ip", "delete", "address",
		fmt.Sprintf("name=%s", p.Interface), "gateway=all")

	ip, ipnet, err := net.ParseCIDR(p.Address)
	if err != nil {
		return fmt.Errorf("parse address %q: %w", p.Address, err)
	}
	ones, _ := ipnet.Mask.Size()

	out, err := hiddenExec("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", p.Interface),
		"static", ip.String(),
		fmt.Sprintf("mask=%d.%d.%d.%d",
			ipnet.Mask[0], ipnet.Mask[1], ipnet.Mask[2], ipnet.Mask[3]),
	)
	if err != nil {
		return fmt.Errorf("设置地址 %s/%d 失败: %v: %s", ip, ones, err, strings.TrimSpace(out))
	}

	if p.MTU > 0 {
		_, _ = hiddenExec("netsh", "interface", "ipv4", "set", "subinterface",
			p.Interface, fmt.Sprintf("mtu=%d", p.MTU), "store=persistent")
		_, _ = hiddenExec("netsh", "interface", "ipv6", "set", "subinterface",
			p.Interface, fmt.Sprintf("mtu=%d", p.MTU), "store=persistent")
	}
	return nil
}

// addRoute sends cidr into the tunnel. The interface index is used as the
// next hop so no gateway address is needed — the tunnel is point-to-point
// from the OS's point of view.
func addRoute(iface, cidr string) error {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	idx, err := interfaceIndex(iface)
	if err != nil {
		return err
	}
	network := ipnet.IP.String()
	mask := net.IP(ipnet.Mask).String()

	// route add fails with "already exists"; delete then add is the
	// reliable way to make this idempotent.
	_, _ = hiddenExec("route", "delete", network)
	out, err := hiddenExec("route", "add", network, "mask", mask,
		"0.0.0.0", "if", fmt.Sprint(idx))
	if err != nil {
		if strings.Contains(out, "already exists") {
			return nil
		}
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func removeRoute(iface, cidr string) error {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	_, _ = hiddenExec("route", "delete", ipnet.IP.String())
	return nil
}

// interfaceIndex resolves a friendly name ("lanbridge") to the Windows
// interface index that `route add ... if N` expects.
func interfaceIndex(name string) (int, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, err
	}
	for _, i := range ifaces {
		if strings.EqualFold(i.Name, name) {
			return i.Index, nil
		}
	}
	// Wintun adapters sometimes surface under a display name with a
	// suffix; fall back to a substring match.
	for _, i := range ifaces {
		if strings.Contains(strings.ToLower(i.Name), strings.ToLower(name)) {
			return i.Index, nil
		}
	}
	return 0, fmt.Errorf("找不到接口 %q", name)
}

// enableMasquerade turns on Internet Connection Sharing-style NAT for the
// tunnel subnet.
//
// Windows has no `iptables -t nat`; the supported mechanism is the WinNat
// PowerShell module (Windows 10 1809+ / Server 2019+). Fallback to the legacy
// ICS COM API is not implemented because WinNat covers every supported SKU and
// has a scriptable interface.
func enableMasquerade(p Plan) error {
	// Find the interface index of the tunnel to use as the internal side.
	idx, err := interfaceIndex(p.Interface)
	if err != nil {
		return err
	}

	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$name = 'LanBridge-NAT'
try { Remove-NetNat -Name $name -Confirm:$false -ErrorAction SilentlyContinue } catch {}
$internal = Get-NetAdapter -InterfaceIndex %d
$external = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceIndex -ne %d -and $_.Name -notlike '*lanbridge*' } | Select-Object -First 1
if (-not $external) { throw '找不到用于 NAT 的外网接口' }
New-NetNat -Name $name -InternalIPInterfaceAddressPrefix '%s' | Out-Null
Write-Output ("NAT 已在 " + $external.Name + " 上启用")
`, idx, idx, tunnelPrefix(p.Address))

	out, err := hiddenExec("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func disableMasquerade(p Plan) error {
	_, _ = hiddenExec("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Remove-NetNat -Name 'LanBridge-NAT' -Confirm:$false -ErrorAction SilentlyContinue")
	return nil
}

// tunnelPrefix derives the NAT prefix from the interface address, e.g.
// 10.66.0.1/24 -> 10.66.0.0/24.
func tunnelPrefix(addr string) string {
	_, ipnet, err := net.ParseCIDR(addr)
	if err != nil {
		return "10.66.0.0/24"
	}
	return ipnet.String()
}
