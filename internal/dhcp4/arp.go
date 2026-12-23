package dhcp4

import (
	"net"
	"strings"

	"github.com/vishvananda/netlink"
)

// NewLinuxARPConflictChecker returns a ConflictChecker backed by the Linux kernel's
// netlink ARP neighbor table. It reports a conflict when a REACHABLE, DELAY, or PROBE
// neighbor entry already exists for the candidate IPv4 address belonging to a DIFFERENT MAC.
//
// It is non-blocking and safe to run with or without raw socket privileges: if the interface
// cannot be resolved or netlink lookup fails, it returns false rather than blocking leases.
func NewLinuxARPConflictChecker() ConflictChecker {
	return func(iface string, ip net.IP, clientMAC string) bool {
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsUnspecified() {
			return false
		}
		linkIdx := 0
		if iface != "" {
			link, err := netlink.LinkByName(iface)
			if err != nil {
				return false
			}
			linkIdx = link.Attrs().Index
		}
		neighs, err := netlink.NeighList(linkIdx, netlink.FAMILY_V4)
		if err != nil {
			return false
		}
		return hasARPConflict(neighs, ip4, clientMAC)
	}
}

func hasARPConflict(neighs []netlink.Neigh, ip net.IP, clientMAC string) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	wantMAC := strings.ToLower(strings.TrimSpace(clientMAC))
	const activeMask = netlink.NUD_REACHABLE | netlink.NUD_DELAY | netlink.NUD_PROBE
	for _, n := range neighs {
		if n.IP == nil || !n.IP.Equal(ip4) {
			continue
		}
		if n.State&activeMask == 0 {
			continue
		}
		if len(n.HardwareAddr) != 6 {
			continue
		}
		nMAC := strings.ToLower(n.HardwareAddr.String())
		if nMAC == "" || nMAC == "00:00:00:00:00:00" {
			continue
		}
		if wantMAC == "" || nMAC != wantMAC {
			return true
		}
	}
	return false
}
