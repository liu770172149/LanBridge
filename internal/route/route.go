// Package route applies the OS-level plumbing a tunnel needs: addressing the
// virtual interface, and deciding which destinations go through it.
//
// The routing model is deliberately asymmetric site-to-site:
//
//	hub (A)   advertises its LAN, e.g. 192.168.41.0/24
//	spoke (B) installs a route for 192.168.41.0/24 via the tunnel
//
// With that in place, a browser on B that types 192.168.41.5 sends the packet
// into the tunnel, A injects it onto its real LAN, and the answer comes back
// the same way. B's own address (192.168.1.33) never enters the picture, which
// is exactly the requirement.
//
// The hub also masquerades traffic arriving from the tunnel, because devices
// on A's LAN that are not A itself would otherwise try to answer 10.66.0.2
// through their own default gateway and the reply would be lost.
package route

import "fmt"

// Plan describes what to configure, in OS-neutral terms.
type Plan struct {
	// Interface is the tunnel device name.
	Interface string
	// Address is the CIDR to assign to the interface, e.g. 10.66.0.1/24.
	Address string
	// MTU to set on the interface.
	MTU int
	// AddRoutes are destination CIDRs to send into the tunnel.
	AddRoutes []string
	// Masquerade asks for source NAT of tunnel-sourced traffic leaving
	// toward the advertized LANs. Only the hub does this.
	Masquerade bool
	// LANInterfaces are the physical interfaces the hub should NAT onto.
	// Empty means "all non-tunnel interfaces".
	LANInterfaces []string
}

// Apply performs the platform configuration.
func Apply(p Plan) error {
	if p.Interface == "" {
		return fmt.Errorf("route: empty interface name")
	}
	if err := configureInterface(p); err != nil {
		return err
	}
	for _, cidr := range p.AddRoutes {
		if err := addRoute(p.Interface, cidr); err != nil {
			return fmt.Errorf("add route %s: %w", cidr, err)
		}
	}
	if p.Masquerade {
		if err := enableMasquerade(p); err != nil {
			return fmt.Errorf("masquerade: %w", err)
		}
	}
	return nil
}

// Cleanup removes the routes we added. Best-effort: a route that is already
// gone is not an error, because that is the state we wanted.
func Cleanup(p Plan) {
	for _, cidr := range p.AddRoutes {
		_ = removeRoute(p.Interface, cidr)
	}
	_ = disableMasquerade(p)
}
