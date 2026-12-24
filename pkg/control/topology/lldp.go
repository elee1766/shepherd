package topology

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	etherTypeLLDP  uint16 = 0x88cc
	etherType8021Q uint16 = 0x8100
	etherType8021A uint16 = 0x88a8

	// Standard IEEE 802.1AB TLV types.
	lldpTLVEnd          uint8 = 0
	lldpTLVChassisID    uint8 = 1
	lldpTLVPortID       uint8 = 2
	lldpTLVTTL          uint8 = 3
	lldpTLVPortDesc     uint8 = 4
	lldpTLVSysName      uint8 = 5
	lldpTLVSysDesc      uint8 = 6
	lldpTLVSysCap       uint8 = 7
	lldpTLVMgmtAddr     uint8 = 8
	lldpTLVOrgSpecific  uint8 = 127
)

// Known OUI prefixes for vendor identification in LLDP Org-Specific TLVs and MAC addresses.
var zyxelOUIs = map[string]struct{}{
	"00:13:49": {},
	"00:19:cb": {},
	"00:23:f8": {},
	"00:a0:c5": {},
	"10:7b:ef": {},
	"28:28:5d": {},
	"40:4a:03": {},
	"4c:9e:ff": {},
	"50:67:f0": {},
	"5c:f4:ab": {},
	"60:31:97": {},
	"98:0d:67": {},
	"a0:e4:cb": {},
	"b0:b2:dc": {},
	"bc:cf:4f": {},
	"c8:6c:87": {},
	"cc:5d:4e": {},
	"d8:ec:e5": {},
	"ec:43:f6": {},
	"f8:f0:82": {},
}

// LLDPOrgTLV holds a decoded Organizationally Specific TLV (Type 127).
type LLDPOrgTLV struct {
	OUI     string `json:"oui"`
	Subtype uint8  `json:"subtype"`
	Vendor  string `json:"vendor,omitempty"`
	Summary string `json:"summary,omitempty"`
	Data    []byte `json:"data,omitempty"`
}

// LLDPNeighbor represents a parsed IEEE 802.1AB LLDP advertisement.
type LLDPNeighbor struct {
	Interface         string       `json:"interface,omitempty"`
	SrcMAC            string       `json:"src_mac,omitempty"`
	DstMAC            string       `json:"dst_mac,omitempty"`
	ChassisID         string       `json:"chassis_id"`
	ChassisIDSubtype  uint8        `json:"chassis_id_subtype"`
	ChassisMAC        string       `json:"chassis_mac,omitempty"`
	PortID            string       `json:"port_id"`
	PortIDSubtype     uint8        `json:"port_id_subtype"`
	TTLSeconds        uint16       `json:"ttl_seconds"`
	PortDescription   string       `json:"port_description,omitempty"`
	SystemName        string       `json:"system_name,omitempty"`
	SystemDescription string       `json:"system_description,omitempty"`
	Capabilities      []string     `json:"capabilities,omitempty"`
	ManagementIP      string       `json:"management_ip,omitempty"`
	ManagementAddrs   []string     `json:"management_addrs,omitempty"`
	PortVLANID        uint16       `json:"port_vlan_id,omitempty"`
	Vendor            string       `json:"vendor,omitempty"`
	OrgTLVs           []LLDPOrgTLV `json:"org_tlvs,omitempty"`
	LastSeen          time.Time    `json:"last_seen"`
	ExpiresAt         time.Time    `json:"expires_at"`
}

// ParseLLDPFrame decodes an IEEE 802.1AB LLDP Ethernet frame (including optional 802.1Q VLAN tag).
func ParseLLDPFrame(raw []byte) (*LLDPNeighbor, error) {
	if len(raw) < 14 {
		return nil, fmt.Errorf("lldp: frame too short (%d bytes)", len(raw))
	}

	dstMAC := net.HardwareAddr(raw[0:6]).String()
	srcMAC := net.HardwareAddr(raw[6:12]).String()
	etherType := binary.BigEndian.Uint16(raw[12:14])
	offset := 14

	// Unwrap single or double VLAN tag (802.1Q / 802.1ad) if present.
	for etherType == etherType8021Q || etherType == etherType8021A {
		if len(raw) < offset+4 {
			return nil, fmt.Errorf("lldp: truncated VLAN header")
		}
		etherType = binary.BigEndian.Uint16(raw[offset+2 : offset+4])
		offset += 4
	}

	if etherType != etherTypeLLDP {
		return nil, fmt.Errorf("lldp: unexpected ethertype 0x%04x (want 0x%04x)", etherType, etherTypeLLDP)
	}

	n, err := ParseLLDPDU(raw[offset:])
	if err != nil {
		return nil, err
	}
	n.SrcMAC = strings.ToLower(srcMAC)
	n.DstMAC = strings.ToLower(dstMAC)
	if n.Vendor == "" {
		n.Vendor = detectLLDPVendor(n)
	}
	return n, nil
}

// ParseLLDPDU decodes the LLDPDU TLV sequence (payload after the Ethernet header).
func ParseLLDPDU(payload []byte) (*LLDPNeighbor, error) {
	if len(payload) < 2 {
		return nil, fmt.Errorf("lldp: empty LLDPDU")
	}

	n := &LLDPNeighbor{}
	var hasChassis, hasPort, hasTTL bool

	pos := 0
	for pos < len(payload) {
		if pos+2 > len(payload) {
			return nil, fmt.Errorf("lldp: truncated TLV header at offset %d", pos)
		}
		hdr := binary.BigEndian.Uint16(payload[pos : pos+2])
		tlvType := uint8(hdr >> 9)
		tlvLen := int(hdr & 0x01ff)
		pos += 2

		if pos+tlvLen > len(payload) {
			return nil, fmt.Errorf("lldp: truncated TLV type=%d len=%d at offset %d", tlvType, tlvLen, pos)
		}
		val := payload[pos : pos+tlvLen]
		pos += tlvLen

		switch tlvType {
		case lldpTLVEnd:
			if tlvLen != 0 {
				return nil, fmt.Errorf("lldp: end TLV has non-zero length %d", tlvLen)
			}
			goto done

		case lldpTLVChassisID:
			if tlvLen < 2 {
				return nil, fmt.Errorf("lldp: chassis ID TLV too short (%d)", tlvLen)
			}
			n.ChassisIDSubtype = val[0]
			n.ChassisID, n.ChassisMAC = decodeLLDPChassisOrPortID(val[0], val[1:], true)
			hasChassis = true

		case lldpTLVPortID:
			if tlvLen < 2 {
				return nil, fmt.Errorf("lldp: port ID TLV too short (%d)", tlvLen)
			}
			n.PortIDSubtype = val[0]
			n.PortID, _ = decodeLLDPChassisOrPortID(val[0], val[1:], false)
			hasPort = true

		case lldpTLVTTL:
			if tlvLen != 2 {
				return nil, fmt.Errorf("lldp: TTL TLV invalid length %d (want 2)", tlvLen)
			}
			n.TTLSeconds = binary.BigEndian.Uint16(val)
			hasTTL = true

		case lldpTLVPortDesc:
			n.PortDescription = cleanPrintable(val)

		case lldpTLVSysName:
			n.SystemName = cleanPrintable(val)

		case lldpTLVSysDesc:
			n.SystemDescription = cleanPrintable(val)

		case lldpTLVSysCap:
			if tlvLen >= 4 {
				enabled := binary.BigEndian.Uint16(val[2:4])
				n.Capabilities = decodeLLDPCapabilities(enabled)
			}

		case lldpTLVMgmtAddr:
			if ipStr, ok := decodeLLDPMgmtAddr(val); ok {
				n.ManagementAddrs = append(n.ManagementAddrs, ipStr)
				if n.ManagementIP == "" {
					n.ManagementIP = ipStr
				} else if net.ParseIP(n.ManagementIP).To4() == nil && net.ParseIP(ipStr).To4() != nil {
					// Prefer IPv4 as primary ManagementIP when both v4 and v6 are advertised.
					n.ManagementIP = ipStr
				}
			}

		case lldpTLVOrgSpecific:
			if tlvLen >= 4 {
				org := decodeLLDPOrgTLV(val, n)
				n.OrgTLVs = append(n.OrgTLVs, org)
			}
		}
	}

done:
	if !hasChassis || !hasPort || !hasTTL {
		return nil, fmt.Errorf("lldp: missing mandatory TLVs (chassis=%v port=%v ttl=%v)", hasChassis, hasPort, hasTTL)
	}
	n.Vendor = detectLLDPVendor(n)
	return n, nil
}

func decodeLLDPChassisOrPortID(subtype uint8, data []byte, isChassis bool) (string, string) {
	// Chassis ID: subtype 4 = MAC address, subtype 5 = Network address.
	// Port ID:    subtype 3 = MAC address, subtype 4 = Network address.
	macSubtype := uint8(3)
	netSubtype := uint8(4)
	if isChassis {
		macSubtype = 4
		netSubtype = 5
	}

	switch subtype {
	case macSubtype:
		if len(data) == 6 {
			mac := strings.ToLower(net.HardwareAddr(data).String())
			return mac, mac
		}
		return strings.ToLower(hex.EncodeToString(data)), ""
	case netSubtype:
		if len(data) >= 2 {
			switch data[0] {
			case 1: // IPv4
				if len(data) >= 5 {
					return net.IP(data[1:5]).String(), ""
				}
			case 2: // IPv6
				if len(data) >= 17 {
					return net.IP(data[1:17]).String(), ""
				}
			}
		}
		return strings.ToLower(hex.EncodeToString(data)), ""
	default:
		s := cleanPrintable(data)
		if s != "" {
			// If it parses as a MAC string, capture it as MAC as well.
			if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
				mac := strings.ToLower(hw.String())
				return mac, mac
			}
			return s, ""
		}
		if len(data) == 6 {
			mac := strings.ToLower(net.HardwareAddr(data).String())
			return mac, mac
		}
		return strings.ToLower(hex.EncodeToString(data)), ""
	}
}

func decodeLLDPMgmtAddr(val []byte) (string, bool) {
	// Format: [addrStringLen(1)] [addrSubtype(1)] [addr(addrStringLen-1)] ...
	if len(val) < 2 {
		return "", false
	}
	addrLen := int(val[0])
	if addrLen < 2 || 1+addrLen > len(val) {
		return "", false
	}
	subtype := val[1]
	addrBytes := val[2 : 1+addrLen]
	switch subtype {
	case 1: // IANA IPv4
		if len(addrBytes) == 4 {
			return net.IP(addrBytes).String(), true
		}
	case 2: // IANA IPv6
		if len(addrBytes) == 16 {
			return net.IP(addrBytes).String(), true
		}
	case 6: // 802 MAC
		if len(addrBytes) == 6 {
			return strings.ToLower(net.HardwareAddr(addrBytes).String()), true
		}
	}
	return "", false
}

func decodeLLDPCapabilities(bitmap uint16) []string {
	type capDef struct {
		bit  uint16
		name string
	}
	defs := []capDef{
		{1 << 0, "other"},
		{1 << 1, "repeater"},
		{1 << 2, "bridge"},
		{1 << 3, "wlan-ap"},
		{1 << 4, "router"},
		{1 << 5, "telephone"},
		{1 << 6, "docsis"},
		{1 << 7, "station"},
	}
	var out []string
	for _, d := range defs {
		if bitmap&d.bit != 0 {
			out = append(out, d.name)
		}
	}
	return out
}

func decodeLLDPOrgTLV(val []byte, n *LLDPNeighbor) LLDPOrgTLV {
	oui := fmt.Sprintf("%02x:%02x:%02x", val[0], val[1], val[2])
	subtype := val[3]
	info := append([]byte(nil), val[4:]...)

	org := LLDPOrgTLV{
		OUI:     oui,
		Subtype: subtype,
		Data:    info,
	}

	switch {
	case isZyxelOUI(oui):
		org.Vendor = "zyxel"
		if s := cleanPrintable(info); s != "" {
			org.Summary = s
		} else {
			org.Summary = hex.EncodeToString(info)
		}
	case oui == "00:80:c2":
		org.Vendor = "ieee802.1"
		if subtype == 1 && len(info) >= 2 {
			pvid := binary.BigEndian.Uint16(info[0:2])
			n.PortVLANID = pvid
			org.Summary = fmt.Sprintf("pvid=%d", pvid)
		} else if subtype == 3 && len(info) >= 3 {
			vid := binary.BigEndian.Uint16(info[0:2])
			nameLen := int(info[2])
			if 3+nameLen <= len(info) {
				org.Summary = fmt.Sprintf("vlan=%d:%s", vid, cleanPrintable(info[3:3+nameLen]))
			}
		}
	case oui == "00:12:0f":
		org.Vendor = "ieee802.3"
		if subtype == 4 && len(info) >= 2 {
			org.Summary = fmt.Sprintf("max-frame=%d", binary.BigEndian.Uint16(info[0:2]))
		}
	case oui == "00:12:bb":
		org.Vendor = "tia-med"
		if s := cleanPrintable(info); s != "" {
			org.Summary = s
		}
	default:
		if s := cleanPrintable(info); s != "" {
			org.Summary = s
		}
	}
	return org
}

func isZyxelOUI(ouiOrMAC string) bool {
	s := strings.ToLower(strings.TrimSpace(ouiOrMAC))
	if len(s) >= 8 {
		_, ok := zyxelOUIs[s[:8]]
		return ok
	}
	return false
}

func detectLLDPVendor(n *LLDPNeighbor) string {
	for _, o := range n.OrgTLVs {
		if o.Vendor == "zyxel" {
			return "zyxel"
		}
	}
	if isZyxelOUI(n.ChassisMAC) || isZyxelOUI(n.SrcMAC) {
		return "zyxel"
	}
	desc := strings.ToLower(n.SystemDescription + " " + n.SystemName)
	for _, kw := range []string{"zyxel", "gs1900", "gs1915", "gs1920", "gs2220", "xgs1930", "xs1930", "nwa", "wax", "wbe"} {
		if strings.Contains(desc, kw) {
			return "zyxel"
		}
	}
	return ""
}

func cleanPrintable(b []byte) string {
	// Trim trailing NULs and whitespace.
	s := strings.TrimRight(string(b), "\x00\r\n\t ")
	s = strings.TrimLeft(s, "\r\n\t ")
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return s
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

type lldpIfaceHandle struct {
	cancel context.CancelFunc
}

// LLDPListener passively listens for IEEE 802.1AB LLDP frames on configured LAN interfaces
// using Linux AF_PACKET sockets (ETH_P_LLDP = 0x88cc). In unprivileged environments lacking
// CAP_NET_RAW, Start degrades gracefully to a no-op while still supporting InjectFrame for tests.
type LLDPListener struct {
	logger     *slog.Logger
	nowFunc    func() time.Time
	onNeighbor func(LLDPNeighbor)

	mu        sync.RWMutex
	neighbors map[string]LLDPNeighbor // key: iface + "|" + chassisID + "|" + portID
	warnings  []string

	sockMu   sync.Mutex
	activeIf map[string]*lldpIfaceHandle
	wg       sync.WaitGroup
}

// NewLLDPListener constructs a passive LLDP listener.
func NewLLDPListener(logger *slog.Logger, onNeighbor func(LLDPNeighbor)) *LLDPListener {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &LLDPListener{
		logger:     logger,
		nowFunc:    func() time.Time { return time.Now().UTC() },
		onNeighbor: onNeighbor,
		neighbors:  make(map[string]LLDPNeighbor),
		activeIf:   make(map[string]*lldpIfaceHandle),
	}
}

// Start attempts to open AF_PACKET sockets on each interface. Missing CAP_NET_RAW or unknown
// interfaces are recorded as non-fatal warnings and ignored gracefully.
func (l *LLDPListener) Start(ctx context.Context, interfaces []string) {
	l.Reconcile(ctx, interfaces)
}

// Reconcile converges active LLDP interface listeners to match interfaces,
// stopping listeners on removed interfaces and opening listeners on newly added ones.
func (l *LLDPListener) Reconcile(ctx context.Context, interfaces []string) {
	desired := make(map[string]struct{}, len(interfaces))
	ordered := make([]string, 0, len(interfaces))
	for _, rawIf := range interfaces {
		ifName := strings.TrimSpace(rawIf)
		if ifName == "" {
			continue
		}
		if _, dup := desired[ifName]; dup {
			continue
		}
		desired[ifName] = struct{}{}
		ordered = append(ordered, ifName)
	}

	l.sockMu.Lock()
	defer l.sockMu.Unlock()

	for ifName, h := range l.activeIf {
		if _, keep := desired[ifName]; !keep {
			h.cancel()
			delete(l.activeIf, ifName)
		}
	}

	var nextWarnings []string
	if ctx.Err() == nil {
		for _, ifName := range ordered {
			if _, active := l.activeIf[ifName]; active {
				continue
			}

			iface, err := net.InterfaceByName(ifName)
			if err != nil {
				nextWarnings = append(nextWarnings, fmt.Sprintf("lldp: interface %q unavailable: %v", ifName, err))
				continue
			}

			fd, err := openLLDPSocket(iface.Index)
			if err != nil {
				if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
					l.logger.Debug("passive LLDP listener unavailable (lacking CAP_NET_RAW)", "interface", ifName, "err", err)
				} else {
					nextWarnings = append(nextWarnings, fmt.Sprintf("lldp: could not listen on %s: %v", ifName, err))
				}
				continue
			}

			ifCtx, cancel := context.WithCancel(ctx)
			handle := &lldpIfaceHandle{cancel: cancel}
			l.activeIf[ifName] = handle
			l.wg.Add(1)
			go func(name string, sockFD int, h *lldpIfaceHandle) {
				defer l.wg.Done()
				defer syscall.Close(sockFD)
				defer func() {
					h.cancel()
					l.sockMu.Lock()
					if l.activeIf[name] == h {
						delete(l.activeIf, name)
					}
					l.sockMu.Unlock()
				}()
				l.readLoop(ifCtx, name, sockFD)
			}(ifName, fd, handle)
		}
	}

	l.mu.Lock()
	for k, n := range l.neighbors {
		if _, keep := desired[n.Interface]; !keep {
			delete(l.neighbors, k)
		}
	}
	l.warnings = nextWarnings
	l.mu.Unlock()
}

// Stop shuts down all active socket goroutines.
func (l *LLDPListener) Stop() {
	l.sockMu.Lock()
	for ifName, h := range l.activeIf {
		h.cancel()
		delete(l.activeIf, ifName)
	}
	l.sockMu.Unlock()
	l.wg.Wait()
}

// InjectFrame parses a raw LLDP Ethernet frame as if received on iface and updates the neighbor table.
func (l *LLDPListener) InjectFrame(iface string, raw []byte) (*LLDPNeighbor, error) {
	n, err := ParseLLDPFrame(raw)
	if err != nil {
		return nil, err
	}
	now := l.nowFunc()
	n.Interface = iface
	n.LastSeen = now
	ttl := time.Duration(n.TTLSeconds) * time.Second
	if n.TTLSeconds > 0 {
		n.ExpiresAt = now.Add(ttl)
	} else {
		n.ExpiresAt = now
	}

	key := iface + "|" + strings.ToLower(n.ChassisID) + "|" + strings.ToLower(n.PortID)
	l.mu.Lock()
	if n.TTLSeconds == 0 {
		// TTL 0 is an LLDP shutdown/withdrawal PDU per IEEE 802.1AB.
		delete(l.neighbors, key)
	} else {
		l.neighbors[key] = *n
	}
	l.mu.Unlock()

	if l.onNeighbor != nil {
		l.onNeighbor(*n)
	}
	return n, nil
}

// Neighbors returns all currently unexpired LLDP neighbors.
func (l *LLDPListener) Neighbors() []LLDPNeighbor {
	now := l.nowFunc()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LLDPNeighbor, 0, len(l.neighbors))
	for k, n := range l.neighbors {
		if !n.ExpiresAt.IsZero() && now.After(n.ExpiresAt) {
			delete(l.neighbors, k)
			continue
		}
		out = append(out, n)
	}
	return out
}

// Warnings returns any non-fatal warnings encountered while starting passive listeners.
func (l *LLDPListener) Warnings() []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]string, len(l.warnings))
	copy(out, l.warnings)
	return out
}

func openLLDPSocket(ifIndex int) (int, error) {
	proto := htons(etherTypeLLDP)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return -1, err
	}

	sa := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifIndex,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}

	// Set a 500ms receive timeout so Stop()/ctx.Done() terminates readLoop promptly.
	tv := syscall.Timeval{Sec: 0, Usec: 500_000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	return fd, nil
}

func (l *LLDPListener) readLoop(ctx context.Context, iface string, fd int) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			l.logger.Debug("lldp recv loop stopped", "interface", iface, "err", err)
			return
		}
		if n <= 0 {
			continue
		}
		if _, err := l.InjectFrame(iface, buf[:n]); err != nil {
			l.logger.Debug("lldp frame parse error", "interface", iface, "err", err)
		}
	}
}
