package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/dataplane/dhcp4"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/dataplane/ra"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type RevokedResponse struct {
	Revoked string `json:"revoked"`
}

func (s *Server) registerNetworkRoutes() {
	// --- Networks ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listNetworks",
		Method:      http.MethodGet,
		Path:        "/api/v1/networks",
		Summary:     "List configured networks and subnets",
		Description: "Required scope: readonly.",
		Tags:        []string{"Networks"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.Network }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body []model.Network }{Body: nonNilSlice(st.Networks)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createNetwork",
		Method:           http.MethodPost,
		Path:             "/api/v1/networks",
		Summary:          "Create or update a network",
		Description:      "Required scope: admin.",
		Tags:             []string{"Networks"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.Network }) (*struct{ Body model.Network }, error) {
		return s.upsertNetwork(ctx, "", in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateNetwork",
		Method:           http.MethodPut,
		Path:             "/api/v1/networks/{id}",
		Summary:          "Create or update a network by ID",
		Description:      "Required scope: admin.",
		Tags:             []string{"Networks"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body model.Network
	}) (*struct{ Body model.Network }, error) {
		return s.upsertNetwork(ctx, in.ID, in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteNetwork",
		Method:      http.MethodDelete,
		Path:        "/api/v1/networks/{id}",
		Summary:     "Delete a network by ID",
		Description: "Required scope: admin.",
		Tags:        []string{"Networks"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "delete network "+in.ID, func(st *model.DesiredState) error {
			idx := -1
			for i, n := range st.Networks {
				if n.ID == in.ID {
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
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	// --- Groups ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listGroups",
		Method:      http.MethodGet,
		Path:        "/api/v1/groups",
		Summary:     "List device groups and DNS profiles",
		Description: "Required scope: readonly.",
		Tags:        []string{"Groups"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.DeviceGroup }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body []model.DeviceGroup }{Body: nonNilSlice(st.Groups)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createGroup",
		Method:           http.MethodPost,
		Path:             "/api/v1/groups",
		Summary:          "Create or update a device group",
		Description:      "Required scope: admin.",
		Tags:             []string{"Groups"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.DeviceGroup }) (*struct{ Body model.DeviceGroup }, error) {
		return s.upsertGroup(ctx, "", in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateGroup",
		Method:           http.MethodPut,
		Path:             "/api/v1/groups/{name}",
		Summary:          "Create or update a device group by name",
		Description:      "Required scope: admin.",
		Tags:             []string{"Groups"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		Name string `path:"name"`
		Body model.DeviceGroup
	}) (*struct{ Body model.DeviceGroup }, error) {
		return s.upsertGroup(ctx, in.Name, in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteGroup",
		Method:      http.MethodDelete,
		Path:        "/api/v1/groups/{name}",
		Summary:     "Delete a device group by name",
		Description: "Required scope: admin.",
		Tags:        []string{"Groups"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		Name string `path:"name"`
	}) (*struct{ Body DeletedResponse }, error) {
		norm := strings.ToLower(strings.TrimSpace(in.Name))
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "delete group "+norm, func(st *model.DesiredState) error {
			idx := -1
			for i, g := range st.Groups {
				if g.Name == norm {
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
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: norm}}, nil
	})

	// --- Devices & Discovered ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listDevices",
		Method:      http.MethodGet,
		Path:        "/api/v1/devices",
		Summary:     "List known devices in the registry",
		Description: "Required scope: readonly.",
		Tags:        []string{"Devices"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.Device }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body []model.Device }{Body: nonNilSlice(st.Devices)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createDevice",
		Method:           http.MethodPost,
		Path:             "/api/v1/devices",
		Summary:          "Create or update a known device",
		Description:      "Required scope: admin.",
		Tags:             []string{"Devices"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.Device }) (*struct{ Body *model.Device }, error) {
		saved, err := s.deps.Registry.UpsertDevice(ctx, in.Body, actorFromCtx(ctx))
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body *model.Device }{Body: saved}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getDevice",
		Method:      http.MethodGet,
		Path:        "/api/v1/devices/{id}",
		Summary:     "Get a known device by ID or hostname",
		Description: "Required scope: readonly.",
		Tags:        []string{"Devices"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body model.Device }, error) {
		st, _ := s.deps.Registry.State()
		for _, d := range st.Devices {
			if d.ID == in.ID || d.Hostname == in.ID {
				return &struct{ Body model.Device }{Body: d}, nil
			}
		}
		return nil, huma.Error404NotFound("device not found")
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateDevice",
		Method:           http.MethodPut,
		Path:             "/api/v1/devices/{id}",
		Summary:          "Update a known device by ID",
		Description:      "Required scope: admin.",
		Tags:             []string{"Devices"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body model.Device
	}) (*struct{ Body *model.Device }, error) {
		dev := in.Body
		dev.ID = in.ID
		saved, err := s.deps.Registry.UpsertDevice(ctx, dev, actorFromCtx(ctx))
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body *model.Device }{Body: saved}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteDevice",
		Method:      http.MethodDelete,
		Path:        "/api/v1/devices/{id}",
		Summary:     "Delete a known device by ID",
		Description: "Required scope: admin.",
		Tags:        []string{"Devices"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		if err := s.deps.Registry.DeleteDevice(ctx, in.ID, actorFromCtx(ctx)); err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listDiscovered",
		Method:      http.MethodGet,
		Path:        "/api/v1/discovered",
		Summary:     "List passively discovered devices observed on the network",
		Description: "Required scope: readonly.",
		Tags:        []string{"Devices"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []model.DiscoveredDevice }, error) {
		list, err := s.deps.Stores.Telemetry.ListDiscovered(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.DiscoveredDevice }{Body: nonNilSlice(list)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "promoteDiscovered",
		Method:           http.MethodPost,
		Path:             "/api/v1/discovered/{mac}/promote",
		Summary:          "Promote a discovered MAC address into a known device",
		Description:      "Required scope: admin.",
		Tags:             []string{"Devices"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		DefaultStatus:    http.StatusCreated,
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		MAC  string `path:"mac"`
		Body model.Device
	}) (*struct{ Body *model.Device }, error) {
		saved, err := s.deps.Registry.PromoteDiscoveredDevice(ctx, in.MAC, in.Body, actorFromCtx(ctx))
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body *model.Device }{Body: saved}, nil
	})

	// --- DHCP Leases & RA ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listLeases",
		Method:      http.MethodGet,
		Path:        "/api/v1/leases",
		Summary:     "List DHCPv4/DHCPv6 leases",
		Description: "Required scope: readonly.",
		Tags:        []string{"DHCP"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Family int    `query:"family" doc:"Address family filter: 4, 6, or 0 for all"`
		Active string `query:"active" doc:"Set to 'false' to include expired/released leases"`
	}) (*struct{ Body []model.Lease }, error) {
		activeOnly := in.Active != "false"
		leases, err := s.deps.Stores.Telemetry.ListLeases(ctx, in.Family, activeOnly)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.Lease }{Body: nonNilSlice(leases)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "makeLeaseStatic",
		Method:      http.MethodPost,
		Path:        "/api/v1/leases/{ip}/make-static",
		Summary:     "Convert a dynamic DHCP lease into a static reservation on a known device",
		Description: "Required scope: admin. Returns 201 if a new known device was created, or 200 if an existing device was updated.",
		Tags:        []string{"DHCP"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		IP string `path:"ip"`
	}) (*struct {
		Status int
		Body   model.Device
	}, error) {
		ip := strings.TrimSpace(in.IP)
		lease, err := s.deps.Stores.Telemetry.GetLeaseByIP(ctx, ip)
		if errors.Is(err, store.ErrNotFound) {
			return nil, huma.Error404NotFound("lease not found")
		}
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}

		addr, err := netip.ParseAddr(strings.TrimSpace(lease.IP))
		if err != nil {
			return nil, huma.Error400BadRequest("invalid lease IP address")
		}
		addr = addr.Unmap()

		var resIPv4, resIPv6IID string
		if lease.Family == 6 || addr.Is6() {
			if !addr.Is6() {
				return nil, huma.Error400BadRequest("lease family 6 requires an IPv6 address")
			}
			resIPv6IID = ipv6InterfaceIDFromAddr(addr)
		} else {
			if !addr.Is4() {
				return nil, huma.Error400BadRequest("lease family 4 requires an IPv4 address")
			}
			resIPv4 = addr.String()
		}

		normMAC := strings.ToLower(strings.TrimSpace(lease.MAC))
		if normMAC == "" {
			return nil, huma.Error400BadRequest("lease has no MAC address")
		}

		var savedID string
		var created bool
		_, err = s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "make lease static "+lease.IP, func(st *model.DesiredState) error {
			netID := strings.TrimSpace(lease.NetworkID)
			if netID == "" {
				netID = findNetworkIDForAddr(st.Networks, addr)
			}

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
			return nil, mutationErr(err)
		}

		cur, _ := s.deps.Registry.State()
		var saved model.Device
		for _, d := range cur.Devices {
			if d.ID == savedID {
				saved = d
				break
			}
		}
		_ = s.deps.Stores.Telemetry.LinkDiscoveredToDevice(ctx, normMAC, saved.ID)
		lease.IsStatic = true
		lease.DeviceID = saved.ID
		_ = s.deps.Stores.Telemetry.UpsertLease(ctx, *lease)

		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		return &struct {
			Status int
			Body   model.Device
		}{Status: status, Body: saved}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "revokeLease",
		Method:      http.MethodDelete,
		Path:        "/api/v1/leases/{ip}",
		Summary:     "Revoke an active DHCP lease by IP address",
		Description: "Required scope: admin.",
		Tags:        []string{"DHCP"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *struct {
		IP string `path:"ip"`
	}) (*struct{ Body RevokedResponse }, error) {
		if s.deps.DHCP != nil {
			if err := s.deps.DHCP.RevokeLease(ctx, in.IP); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		} else {
			if err := s.deps.Stores.Telemetry.DeleteLeaseByIP(ctx, in.IP); err != nil {
				return nil, huma.Error500InternalServerError(err.Error())
			}
		}
		return &struct{ Body RevokedResponse }{Body: RevokedResponse{Revoked: in.IP}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getDHCPPools",
		Method:      http.MethodGet,
		Path:        "/api/v1/dhcp/pools",
		Summary:     "Get live DHCPv4 pool utilization statistics",
		Description: "Required scope: readonly.",
		Tags:        []string{"DHCP"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []dhcp4.PoolUtilization }, error) {
		if s.deps.DHCP == nil {
			return &struct{ Body []dhcp4.PoolUtilization }{Body: []dhcp4.PoolUtilization{}}, nil
		}
		return &struct{ Body []dhcp4.PoolUtilization }{Body: nonNilSlice(s.deps.DHCP.PoolUtilization())}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getRAStatus",
		Method:      http.MethodGet,
		Path:        "/api/v1/ra/status",
		Summary:     "Get IPv6 Router Advertisement status per interface",
		Description: "Required scope: readonly.",
		Tags:        []string{"DHCP"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []ra.InterfaceStatus }, error) {
		if s.deps.DHCP == nil {
			return &struct{ Body []ra.InterfaceStatus }{Body: []ra.InterfaceStatus{}}, nil
		}
		return &struct{ Body []ra.InterfaceStatus }{Body: nonNilSlice(s.deps.DHCP.RAStatus())}, nil
	})
}

func (s *Server) upsertNetwork(ctx context.Context, pathID string, netCfg model.Network) (*struct{ Body model.Network }, error) {
	if pathID != "" {
		netCfg.ID = pathID
	}
	if netCfg.ID == "" {
		netCfg.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "upsert network "+netCfg.ID, func(st *model.DesiredState) error {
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
		return nil, mutationErr(err)
	}
	return &struct{ Body model.Network }{Body: netCfg}, nil
}

func (s *Server) upsertGroup(ctx context.Context, pathName string, grp model.DeviceGroup) (*struct{ Body model.DeviceGroup }, error) {
	if pathName != "" {
		grp.Name = pathName
	}
	_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "upsert group "+grp.Name, func(st *model.DesiredState) error {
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
		return nil, mutationErr(err)
	}
	return &struct{ Body model.DeviceGroup }{Body: grp}, nil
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
