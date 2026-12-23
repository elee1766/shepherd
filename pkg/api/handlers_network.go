package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/store"
)

// --- Networks & Groups ---

func (s *Server) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Networks)
}

func (s *Server) handleUpsertNetwork(w http.ResponseWriter, r *http.Request) {
	var netCfg model.Network
	if err := decodeJSON(r, &netCfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		netCfg.ID = id
	}
	if netCfg.ID == "" {
		netCfg.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert network "+netCfg.ID, func(st *model.DesiredState) error {
		for i := range st.Networks {
			if st.Networks[i].ID == netCfg.ID {
				st.Networks[i] = netCfg
				return nil
			}
		}
		st.Networks = append(st.Networks, netCfg)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, netCfg)
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete network "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, n := range st.Networks {
			if n.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Networks = append(st.Networks[:idx], st.Networks[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Groups)
}

func (s *Server) handleUpsertGroup(w http.ResponseWriter, r *http.Request) {
	var grp model.DeviceGroup
	if err := decodeJSON(r, &grp); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name := r.PathValue("name"); name != "" {
		grp.Name = name
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert group "+grp.Name, func(st *model.DesiredState) error {
		for i := range st.Groups {
			if st.Groups[i].Name == strings.ToLower(strings.TrimSpace(grp.Name)) {
				st.Groups[i] = grp
				return nil
			}
		}
		st.Groups = append(st.Groups, grp)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, grp)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete group "+name, func(st *model.DesiredState) error {
		idx := -1
		for i, g := range st.Groups {
			if g.Name == name {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Groups = append(st.Groups[:idx], st.Groups[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name})
}

// --- Devices & Discovered ---

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Devices)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _ := s.deps.Registry.State()
	for _, d := range st.Devices {
		if d.ID == id || d.Hostname == id {
			writeJSON(w, http.StatusOK, d)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "device not found")
}

func (s *Server) handleUpsertDevice(w http.ResponseWriter, r *http.Request) {
	var dev model.Device
	if err := decodeJSON(r, &dev); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		dev.ID = id
	}
	saved, err := s.deps.Registry.UpsertDevice(r.Context(), dev, s.actor(r))
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Registry.DeleteDevice(r.Context(), id, s.actor(r)); err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListDiscovered(w http.ResponseWriter, r *http.Request) {
	list, err := s.deps.Stores.Telemetry.ListDiscovered(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handlePromoteDiscovered(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")
	var dev model.Device
	if err := decodeJSON(r, &dev); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.deps.Registry.PromoteDiscoveredDevice(r.Context(), mac, dev, s.actor(r))
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

// --- DHCP & RA ---

func (s *Server) handleListLeases(w http.ResponseWriter, r *http.Request) {
	family, _ := strconv.Atoi(r.URL.Query().Get("family"))
	activeOnly := r.URL.Query().Get("active") != "false"
	leases, err := s.deps.Stores.Telemetry.ListLeases(r.Context(), family, activeOnly)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, leases)
}

func (s *Server) handleMakeLeaseStatic(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PathValue("ip"))
	lease, err := s.deps.Stores.Telemetry.GetLeaseByIP(r.Context(), ip)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "lease not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	addr, err := netip.ParseAddr(strings.TrimSpace(lease.IP))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid lease IP address")
		return
	}
	addr = addr.Unmap()

	var resIPv4, resIPv6IID string
	if lease.Family == 6 || addr.Is6() {
		if !addr.Is6() {
			writeErr(w, http.StatusBadRequest, "lease family 6 requires an IPv6 address")
			return
		}
		resIPv6IID = ipv6InterfaceIDFromAddr(addr)
	} else {
		if !addr.Is4() {
			writeErr(w, http.StatusBadRequest, "lease family 4 requires an IPv4 address")
			return
		}
		resIPv4 = addr.String()
	}

	normMAC := strings.ToLower(strings.TrimSpace(lease.MAC))
	if normMAC == "" {
		writeErr(w, http.StatusBadRequest, "lease has no MAC address")
		return
	}

	var savedID string
	var created bool
	_, err = s.deps.Registry.Mutate(r.Context(), s.actor(r), "make lease static "+lease.IP, func(st *model.DesiredState) error {
		netID := strings.TrimSpace(lease.NetworkID)
		if netID == "" {
			netID = findNetworkIDForAddr(st.Networks, addr)
		}

		// Update existing Known Device if one already owns this MAC.
		for i := range st.Devices {
			d := &st.Devices[i]
			if !deviceHasMAC(d, normMAC) {
				continue
			}

			updatedRes := false
			for j := range d.Reservations {
				if d.Reservations[j].NetworkID == netID {
					if resIPv4 != "" {
						d.Reservations[j].IPv4 = resIPv4
					}
					if resIPv6IID != "" {
						d.Reservations[j].IPv6InterfaceID = resIPv6IID
					}
					updatedRes = true
					break
				}
			}
			if !updatedRes {
				d.Reservations = append(d.Reservations, model.Reservation{
					NetworkID:       netID,
					IPv4:            resIPv4,
					IPv6InterfaceID: resIPv6IID,
				})
			}
			savedID = d.ID
			created = false
			return nil
		}

		// Create a new Known Device for this MAC.
		existingNames := make(map[string]struct{}, len(st.Devices)*2)
		for _, d := range st.Devices {
			existingNames[strings.ToLower(strings.TrimSpace(d.Hostname))] = struct{}{}
			for _, a := range d.Aliases {
				existingNames[strings.ToLower(strings.TrimSpace(a))] = struct{}{}
			}
		}

		groups := []string{}
		for _, g := range st.Groups {
			if strings.EqualFold(g.Name, "trusted") {
				groups = []string{"trusted"}
				break
			}
		}

		dev := model.Device{
			ID:       uuid.NewString(),
			Hostname: sanitizeLeaseHostname(lease.Hostname, normMAC, existingNames),
			MACs:     []string{normMAC},
			Groups:   groups,
			Reservations: []model.Reservation{
				{
					NetworkID:       netID,
					IPv4:            resIPv4,
					IPv6InterfaceID: resIPv6IID,
				},
			},
		}
		st.Devices = append(st.Devices, dev)
		savedID = dev.ID
		created = true
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}

	cur, _ := s.deps.Registry.State()
	var saved model.Device
	for _, d := range cur.Devices {
		if d.ID == savedID {
			saved = d
			break
		}
	}
	_ = s.deps.Stores.Telemetry.LinkDiscoveredToDevice(r.Context(), normMAC, saved.ID)
	lease.IsStatic = true
	lease.DeviceID = saved.ID
	_ = s.deps.Stores.Telemetry.UpsertLease(r.Context(), *lease)

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, saved)
}

func (s *Server) handleRevokeLease(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if s.deps.DHCP != nil {
		if err := s.deps.DHCP.RevokeLease(r.Context(), ip); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	} else {
		if err := s.deps.Stores.Telemetry.DeleteLeaseByIP(r.Context(), ip); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": ip})
}

func (s *Server) handleDHCPPools(w http.ResponseWriter, r *http.Request) {
	if s.deps.DHCP == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DHCP.PoolUtilization())
}

func (s *Server) handleRAStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.DHCP == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DHCP.RAStatus())
}

// --- Network & Lease Helpers ---

func deviceHasMAC(d *model.Device, normMAC string) bool {
	for _, m := range d.MACs {
		if strings.EqualFold(strings.TrimSpace(m), normMAC) {
			return true
		}
	}
	return false
}

func ipv6InterfaceIDFromAddr(addr netip.Addr) string {
	var iid [16]byte
	b := addr.As16()
	copy(iid[8:], b[8:])
	return netip.AddrFrom16(iid).String()
}

func findNetworkIDForAddr(networks []model.Network, addr netip.Addr) string {
	for _, n := range networks {
		if addr.Is4() && n.IPv4CIDR != "" {
			if pfx, err := netip.ParsePrefix(n.IPv4CIDR); err == nil && pfx.Contains(addr) {
				return n.ID
			}
		}
		if addr.Is6() && n.IPv6Prefix != "" {
			if pfx, err := netip.ParsePrefix(n.IPv6Prefix); err == nil && pfx.Contains(addr) {
				return n.ID
			}
		}
	}
	return ""
}

func sanitizeLeaseHostname(raw, mac string, existing map[string]struct{}) string {
	last4 := macSuffix4(mac)
	s := strings.ToLower(strings.TrimSpace(raw))
	if dot := strings.IndexByte(s, '.'); dot > 0 {
		s = s[:dot]
	}

	var b strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	base := strings.Trim(b.String(), "-")
	if len(base) > 63 {
		base = strings.TrimRight(base[:63], "-")
	}
	if base == "" {
		base = "device-" + last4
	}
	if _, clash := existing[base]; !clash {
		return base
	}
	candidate := truncateDNSLabel(base, "-"+last4)
	if _, clash := existing[candidate]; !clash {
		return candidate
	}
	for n := 2; ; n++ {
		c := truncateDNSLabel(base, "-"+strconv.Itoa(n))
		if _, clash := existing[c]; !clash {
			return c
		}
	}
}

func macSuffix4(mac string) string {
	hex := make([]byte, 0, len(mac))
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			hex = append(hex, c)
		} else if c >= 'A' && c <= 'F' {
			hex = append(hex, c+('a'-'A'))
		}
	}
	if len(hex) > 4 {
		hex = hex[len(hex)-4:]
	}
	if len(hex) == 0 {
		return "0000"
	}
	return string(hex)
}

func truncateDNSLabel(base, suffix string) string {
	maxBase := 63 - len(suffix)
	if maxBase < 1 {
		return strings.Trim(suffix, "-")
	}
	if len(base) > maxBase {
		base = strings.TrimRight(base[:maxBase], "-")
	}
	if base == "" {
		base = "d"
	}
	return base + suffix
}
