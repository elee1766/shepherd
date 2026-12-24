package topology

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

// --- LLDP Wire-Frame Builder Helper ---

func buildTLV(tlvType uint8, value []byte) []byte {
	hdr := (uint16(tlvType) << 9) | uint16(len(value)&0x01ff)
	out := make([]byte, 2+len(value))
	binary.BigEndian.PutUint16(out[0:2], hdr)
	copy(out[2:], value)
	return out
}

func buildLLDPEthernetFrame(srcMAC net.HardwareAddr, vlanID uint16, tlvs ...[]byte) []byte {
	// Nearest-bridge LLDP multicast destination MAC: 01:80:c2:00:00:0e
	dst := []byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}
	var frame []byte
	frame = append(frame, dst...)
	frame = append(frame, srcMAC...)
	if vlanID > 0 {
		frame = append(frame, 0x81, 0x00)
		var tag [2]byte
		binary.BigEndian.PutUint16(tag[:], vlanID)
		frame = append(frame, tag[:]...)
	}
	frame = append(frame, 0x88, 0xcc)
	for _, t := range tlvs {
		frame = append(frame, t...)
	}
	// End of LLDPDU TLV (type 0, len 0)
	frame = append(frame, 0x00, 0x00)
	return frame
}

func buildMgmtAddrTLV(ip net.IP) []byte {
	var subtype byte
	var addrBytes []byte
	if v4 := ip.To4(); v4 != nil {
		subtype = 1
		addrBytes = v4
	} else {
		subtype = 2
		addrBytes = ip.To16()
	}
	val := []byte{byte(1 + len(addrBytes)), subtype}
	val = append(val, addrBytes...)
	// Interface numbering subtype (2 = ifIndex), ifIndex=1, OID len=0
	val = append(val, 2, 0, 0, 0, 1, 0)
	return buildTLV(lldpTLVMgmtAddr, val)
}

func TestParseLLDPFrame_ZyxelSwitchAndAP(t *testing.T) {
	swMAC := net.HardwareAddr{0xcc, 0x5d, 0x4e, 0x11, 0x22, 0x33} // Zyxel OUI cc:5d:4e

	// Build a realistic Zyxel GS1900-24HP LLDP Ethernet wire frame.
	chassisVal := append([]byte{4}, swMAC...) // Subtype 4 = MAC address
	portVal := append([]byte{5}, []byte("gi1")...)
	ttlVal := []byte{0x00, 0x78} // 120 seconds
	sysCapVal := []byte{0x00, 0x04, 0x00, 0x04} // Bridge supported & enabled
	pvidOrg := []byte{0x00, 0x80, 0xc2, 0x01, 0x00, 0x0a} // IEEE 802.1 PVID = 10
	zyxelOrg := append([]byte{0xcc, 0x5d, 0x4e, 0x01}, []byte("GS1900-24HP")...)

	frame := buildLLDPEthernetFrame(swMAC, 0,
		buildTLV(lldpTLVChassisID, chassisVal),
		buildTLV(lldpTLVPortID, portVal),
		buildTLV(lldpTLVTTL, ttlVal),
		buildTLV(lldpTLVPortDesc, []byte("Uplink to jelly")),
		buildTLV(lldpTLVSysName, []byte("zyxel-core-sw")),
		buildTLV(lldpTLVSysDesc, []byte("Zyxel GS1900-24HP 24-Port GbE Smart Managed Switch")),
		buildTLV(lldpTLVSysCap, sysCapVal),
		buildMgmtAddrTLV(net.ParseIP("192.168.0.2")),
		buildTLV(lldpTLVOrgSpecific, pvidOrg),
		buildTLV(lldpTLVOrgSpecific, zyxelOrg),
	)

	n, err := ParseLLDPFrame(frame)
	if err != nil {
		t.Fatalf("ParseLLDPFrame failed: %v", err)
	}
	if n.SrcMAC != "cc:5d:4e:11:22:33" {
		t.Errorf("SrcMAC = %q, want cc:5d:4e:11:22:33", n.SrcMAC)
	}
	if n.ChassisID != "cc:5d:4e:11:22:33" || n.ChassisMAC != "cc:5d:4e:11:22:33" || n.ChassisIDSubtype != 4 {
		t.Errorf("unexpected chassis: id=%q mac=%q subtype=%d", n.ChassisID, n.ChassisMAC, n.ChassisIDSubtype)
	}
	if n.PortID != "gi1" || n.PortIDSubtype != 5 {
		t.Errorf("unexpected port: id=%q subtype=%d", n.PortID, n.PortIDSubtype)
	}
	if n.TTLSeconds != 120 {
		t.Errorf("TTLSeconds = %d, want 120", n.TTLSeconds)
	}
	if n.PortDescription != "Uplink to jelly" {
		t.Errorf("PortDescription = %q", n.PortDescription)
	}
	if n.SystemName != "zyxel-core-sw" {
		t.Errorf("SystemName = %q", n.SystemName)
	}
	if !strings.Contains(n.SystemDescription, "GS1900-24HP") {
		t.Errorf("SystemDescription = %q", n.SystemDescription)
	}
	if n.ManagementIP != "192.168.0.2" {
		t.Errorf("ManagementIP = %q, want 192.168.0.2", n.ManagementIP)
	}
	if n.PortVLANID != 10 {
		t.Errorf("PortVLANID = %d, want 10", n.PortVLANID)
	}
	if n.Vendor != "zyxel" {
		t.Errorf("Vendor = %q, want zyxel", n.Vendor)
	}
	if len(n.OrgTLVs) != 2 || n.OrgTLVs[1].OUI != "cc:5d:4e" || n.OrgTLVs[1].Vendor != "zyxel" || n.OrgTLVs[1].Summary != "GS1900-24HP" {
		t.Errorf("unexpected OrgTLVs: %+v", n.OrgTLVs)
	}
	if len(n.Capabilities) != 1 || n.Capabilities[0] != "bridge" {
		t.Errorf("Capabilities = %v, want [bridge]", n.Capabilities)
	}

	// VLAN-tagged (802.1Q) Zyxel AP frame with IPv6 + IPv4 mgmt addresses.
	apMAC := net.HardwareAddr{0x5c, 0xf4, 0xab, 0xaa, 0xbb, 0xcc}
	apFrame := buildLLDPEthernetFrame(apMAC, 20,
		buildTLV(lldpTLVChassisID, append([]byte{4}, apMAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("eth0")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x3c}),
		buildTLV(lldpTLVSysName, []byte("zyxel-nwa50ax")),
		buildTLV(lldpTLVSysDesc, []byte("Zyxel NWA50AX WiFi 6 Access Point")),
		buildTLV(lldpTLVSysCap, []byte{0x00, 0x0c, 0x00, 0x0c}), // bridge + wlan-ap
		buildMgmtAddrTLV(net.ParseIP("fe80::5ef4:abff:feaa:bbcc")),
		buildMgmtAddrTLV(net.ParseIP("192.168.0.3")),
	)
	apN, err := ParseLLDPFrame(apFrame)
	if err != nil {
		t.Fatalf("ParseLLDPFrame (802.1Q AP) failed: %v", err)
	}
	if apN.SystemName != "zyxel-nwa50ax" || apN.ManagementIP != "192.168.0.3" || apN.Vendor != "zyxel" {
		t.Errorf("unexpected AP neighbor: %+v", apN)
	}
	if len(apN.ManagementAddrs) != 2 {
		t.Errorf("expected 2 management addrs, got %v", apN.ManagementAddrs)
	}
}

func TestParseLLDPFrame_Errors(t *testing.T) {
	if _, err := ParseLLDPFrame([]byte{1, 2, 3}); err == nil {
		t.Error("expected error for short frame")
	}
	// Wrong EtherType (IPv4 0x0800)
	nonLLDP := make([]byte, 20)
	nonLLDP[12], nonLLDP[13] = 0x08, 0x00
	if _, err := ParseLLDPFrame(nonLLDP); err == nil {
		t.Error("expected error for non-LLDP ethertype")
	}
	// Missing TTL mandatory TLV
	mac := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	incomplete := buildLLDPEthernetFrame(mac, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, mac...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("p1")...)),
	)
	if _, err := ParseLLDPFrame(incomplete); err == nil {
		t.Error("expected error when mandatory TTL TLV is missing")
	}
}

func TestLLDPListener_LifecycleAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now
	l := NewLLDPListener(nil, nil)
	l.nowFunc = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	// Best-effort Start on nonexistent interface degrades gracefully without panicking.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l.Start(ctx, []string{"nonexistent-iface-999"})
	defer l.Stop()

	swMAC := net.HardwareAddr{0xcc, 0x5d, 0x4e, 0x01, 0x02, 0x03}
	frame := buildLLDPEthernetFrame(swMAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, swMAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi1")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x1e}), // 30s
		buildTLV(lldpTLVSysName, []byte("zyxel-sw")),
	)
	if _, err := l.InjectFrame("eth3", frame); err != nil {
		t.Fatalf("InjectFrame failed: %v", err)
	}
	if nbs := l.Neighbors(); len(nbs) != 1 || nbs[0].Interface != "eth3" {
		t.Fatalf("expected 1 neighbor on eth3, got %+v", nbs)
	}

	// Advance clock past TTL -> pruned.
	mu.Lock()
	curNow = now.Add(35 * time.Second)
	mu.Unlock()
	if nbs := l.Neighbors(); len(nbs) != 0 {
		t.Fatalf("expected expired neighbor to be pruned, got %+v", nbs)
	}

	// Re-inject, then withdraw with TTL=0.
	if _, err := l.InjectFrame("eth3", frame); err != nil {
		t.Fatalf("re-inject failed: %v", err)
	}
	withdraw := buildLLDPEthernetFrame(swMAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, swMAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi1")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x00}),
	)
	if _, err := l.InjectFrame("eth3", withdraw); err != nil {
		t.Fatalf("withdraw inject failed: %v", err)
	}
	if nbs := l.Neighbors(); len(nbs) != 0 {
		t.Fatalf("expected TTL=0 withdrawal to remove neighbor, got %+v", nbs)
	}
}

func TestGoSNMPWalker_BuildClientV2cAndV3(t *testing.T) {
	w := NewGoSNMPWalker()
	ctx := context.Background()

	// v2c defaults
	g2, err := w.buildClient(ctx, model.InfraNode{
		ID:           "sw1",
		ManagementIP: "192.168.0.2",
		SNMPVersion:  "2c",
		SNMPCommunity: "home-ro",
	})
	if err != nil {
		t.Fatalf("v2c buildClient error: %v", err)
	}
	if g2.Version != gosnmp.Version2c || g2.Community != "home-ro" || g2.Port != 161 {
		t.Errorf("unexpected v2c client: version=%v comm=%q port=%d", g2.Version, g2.Community, g2.Port)
	}

	// v3 SHA256 + AES
	g3, err := w.buildClient(ctx, model.InfraNode{
		ID:              "sw2",
		ManagementIP:    "192.168.0.3",
		SNMPPort:        1161,
		SNMPVersion:     "3",
		SNMPv3User:      "shepherd",
		SNMPv3AuthProto: "SHA256",
		SNMPv3AuthPass:  "authsecret",
		SNMPv3PrivProto: "AES",
		SNMPv3PrivPass:  "privsecret",
	})
	if err != nil {
		t.Fatalf("v3 buildClient error: %v", err)
	}
	if g3.Version != gosnmp.Version3 || g3.MsgFlags != gosnmp.AuthPriv || g3.Port != 1161 {
		t.Errorf("unexpected v3 client: version=%v flags=%v port=%d", g3.Version, g3.MsgFlags, g3.Port)
	}
	usm, ok := g3.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if !ok || usm.UserName != "shepherd" || usm.AuthenticationProtocol != gosnmp.SHA256 || usm.PrivacyProtocol != gosnmp.AES {
		t.Errorf("unexpected v3 USM params: %+v", usm)
	}

	// v3 MD5 + DES
	g3md5, err := w.buildClient(ctx, model.InfraNode{
		ID:              "sw3",
		ManagementIP:    "192.168.0.4",
		SNMPVersion:     "v3",
		SNMPv3User:      "legacy",
		SNMPv3AuthProto: "md5",
		SNMPv3AuthPass:  "authpass",
		SNMPv3PrivProto: "des",
		SNMPv3PrivPass:  "privpass",
	})
	if err != nil {
		t.Fatalf("v3 MD5+DES buildClient error: %v", err)
	}
	usm2 := g3md5.SecurityParameters.(*gosnmp.UsmSecurityParameters)
	if usm2.AuthenticationProtocol != gosnmp.MD5 || usm2.PrivacyProtocol != gosnmp.DES {
		t.Errorf("unexpected v3 MD5+DES params: %+v", usm2)
	}
}

// --- Fake SNMP Walker for Zyxel Switch + AP Fixtures ---

type fakeSNMPWalker struct {
	mu      sync.RWMutex
	trees   map[string]map[string][]SNMPVar // nodeID -> rootOID -> vars
	nodeErr map[string]error
}

func newFakeSNMPWalker() *fakeSNMPWalker {
	return &fakeSNMPWalker{
		trees:   make(map[string]map[string][]SNMPVar),
		nodeErr: make(map[string]error),
	}
}

func (f *fakeSNMPWalker) setSubtree(nodeID, rootOID string, vars []SNMPVar) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.trees[nodeID] == nil {
		f.trees[nodeID] = make(map[string][]SNMPVar)
	}
	f.trees[nodeID][normalizeOID(rootOID)] = vars
}

func (f *fakeSNMPWalker) setError(nodeID string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodeErr[nodeID] = err
}

func (f *fakeSNMPWalker) Walk(_ context.Context, node model.InfraNode, rootOID string) ([]SNMPVar, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if err, ok := f.nodeErr[node.ID]; ok {
		return nil, err
	}
	byRoot := f.trees[node.ID]
	if byRoot == nil {
		return nil, nil
	}
	vars := byRoot[normalizeOID(rootOID)]
	out := make([]SNMPVar, len(vars))
	copy(out, vars)
	return out, nil
}

func macOID(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%d.%d.%d.%d.%d.%d", hw[0], hw[1], hw[2], hw[3], hw[4], hw[5])
}

func mustMACBytes(mac string) []byte {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	return []byte(hw)
}

func openTopologyTestEnv(t *testing.T, st *model.DesiredState) (*registry.Manager, *store.Stores, *bus.Bus) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	evBus := bus.New(64)
	mgr, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	if _, _, _, err := mgr.Apply(ctx, st, "test", "seed topology state"); err != nil {
		t.Fatalf("apply state: %v", err)
	}
	return mgr, stores, evBus
}

func TestTopologyEngine_ZyxelSwitchAPTrunkDisambiguationAndManualOverride(t *testing.T) {
	const (
		routerMAC   = "00:0d:b9:aa:bb:01"
		switchMAC   = "cc:5d:4e:10:00:01"
		apMAC       = "5c:f4:ab:20:00:01"
		nasMAC      = "aa:bb:cc:00:00:10"
		iphoneMAC   = "aa:bb:cc:00:00:20"
		iotPlugMAC  = "aa:bb:cc:00:00:21"
		officePCMAC = "aa:bb:cc:00:00:30"
		directMAC   = "aa:bb:cc:00:00:40"
	)

	st := model.DefaultDesiredState()
	st.System.Hostname = "jelly"
	st.System.WANInterface = "eth1"
	st.Networks = []model.Network{
		{
			ID:          "lan",
			Name:        "Home LAN",
			Interface:   "eth3",
			Enabled:     true,
			IPv4CIDR:    "192.168.0.0/24",
			IPv4Gateway: "192.168.0.1",
			IPv6Mode:    "disabled",
		},
	}
	st.Devices = []model.Device{
		{
			ID:           "dev-sw",
			Hostname:     "zyxel-sw",
			MACs:         []string{switchMAC},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.2"}},
			Groups:       []string{"servers"},
		},
		{
			ID:           "dev-nas",
			Hostname:     "nas",
			DisplayName:  "TrueNAS",
			DeviceType:   "server",
			MACs:         []string{nasMAC},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.10"}},
			Groups:       []string{"servers"},
		},
		{
			ID:           "dev-iphone",
			Hostname:     "iphone",
			DisplayName:  "Alice iPhone",
			DeviceType:   "phone",
			MACs:         []string{iphoneMAC},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.20"}},
			Groups:       []string{"trusted"},
		},
		{
			ID:           "dev-office-pc",
			Hostname:     "office-pc",
			DisplayName:  "Office Workstation",
			DeviceType:   "desktop",
			MACs:         []string{officePCMAC},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.30"}},
			Groups:       []string{"trusted"},
		},
		{
			ID:           "dev-direct",
			Hostname:     "direct-box",
			MACs:         []string{directMAC},
			Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.40"}},
			Groups:       []string{"servers"},
		},
	}
	st.Topology = model.TopologyConfig{
		LLDPEnabled:     true,
		PollIntervalSec: 60,
		InfraNodes: []model.InfraNode{
			{
				ID:            "zyxel-sw",
				Name:          "Zyxel GS1900-24HP",
				Kind:          "switch",
				Vendor:        "zyxel",
				ManagementIP:  "192.168.0.2",
				ParentNodeID:  "router",
				UplinkPort:    "gi1",
				SNMPEnabled:   true,
				SNMPVersion:   "2c",
				SNMPCommunity: "public",
				PortLabels: map[string]string{
					"1": "Uplink jelly",
					"3": "NAS",
					"4": "Office Unmanaged",
					"8": "Zyxel AP",
				},
			},
			{
				// Deliberately leave ParentNodeID empty so LLDP-MIB from zyxel-sw resolves the uplink!
				ID:            "zyxel-ap",
				Name:          "Zyxel NWA50AX",
				Kind:          "ap",
				Vendor:        "zyxel",
				ManagementIP:  "192.168.0.3",
				SNMPEnabled:   true,
				SNMPVersion:   "2c",
				SNMPCommunity: "public",
			},
			{
				ID:           "unmanaged-office-sw",
				Name:         "Office 5-Port Dumb Switch",
				Kind:         "switch",
				Vendor:       "generic",
				ParentNodeID: "zyxel-sw",
				UplinkPort:   "gi4 (Office Unmanaged)",
				SNMPEnabled:  false,
			},
		},
		DeviceLinks: []model.ManualDeviceLink{
			{
				DeviceID:       "dev-office-pc",
				InfraNodeID:    "unmanaged-office-sw",
				Port:           "Port 2",
				ConnectionType: "wired",
			},
		},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	ctx := context.Background()

	// Seed unknown IoT Wi-Fi device in telemetry store so its IP/vendor get picked up.
	if err := stores.Telemetry.UpsertDiscovered(ctx, model.DiscoveredDevice{
		MAC:              iotPlugMAC,
		Vendor:           "Espressif",
		LastIPv4:         "192.168.0.121",
		ObservedHostname: "smart-plug-1",
		NetworkID:        "lan",
		Interface:        "eth3",
		FirstSeen:        time.Now().UTC(),
		LastSeen:         time.Now().UTC(),
		Online:           true,
	}); err != nil {
		t.Fatalf("seed discovered: %v", err)
	}

	// Build realistic Zyxel Switch + Zyxel AP SNMP walk fixtures.
	walker := newFakeSNMPWalker()

	// Zyxel Switch IF-MIB (ifIndex 101=gi1 uplink, 103=gi3 NAS, 104=gi4 office switch, 108=gi8 AP trunk)
	// Using non-trivial bridgePort -> ifIndex mapping (1->101, 3->103, 4->104, 8->108) to test BRIDGE-MIB mapping!
	walker.setSubtree("zyxel-sw", OIDDot1dBridgeAddr, []SNMPVar{
		{OID: "1.3.6.1.2.1.17.1.1.0", Value: mustMACBytes(switchMAC)},
	})
	walker.setSubtree("zyxel-sw", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.101", Value: "GigabitEthernet1"},
		{OID: "1.3.6.1.2.1.2.2.1.8.101", Value: 1},
		{OID: "1.3.6.1.2.1.2.2.1.2.103", Value: "GigabitEthernet3"},
		{OID: "1.3.6.1.2.1.2.2.1.8.103", Value: 1},
		{OID: "1.3.6.1.2.1.2.2.1.2.104", Value: "GigabitEthernet4"},
		{OID: "1.3.6.1.2.1.2.2.1.8.104", Value: 1},
		{OID: "1.3.6.1.2.1.2.2.1.2.108", Value: "GigabitEthernet8"},
		{OID: "1.3.6.1.2.1.2.2.1.8.108", Value: 1},
	})
	walker.setSubtree("zyxel-sw", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.101", Value: "gi1"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.101", Value: uint32(2500)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.101", Value: uint64(1_000_000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.101", Value: uint64(500_000)},

		{OID: "1.3.6.1.2.1.31.1.1.1.1.103", Value: "gi3"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.103", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.103", Value: uint64(200_000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.103", Value: uint64(400_000)},

		{OID: "1.3.6.1.2.1.31.1.1.1.1.104", Value: "gi4"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.104", Value: uint32(1000)},

		{OID: "1.3.6.1.2.1.31.1.1.1.1.108", Value: "gi8"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.108", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.108", Value: uint64(300_000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.108", Value: uint64(600_000)},
	})
	walker.setSubtree("zyxel-sw", OIDDot1dBasePortTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.17.1.4.1.2.1", Value: 101},
		{OID: "1.3.6.1.2.1.17.1.4.1.2.3", Value: 103},
		{OID: "1.3.6.1.2.1.17.1.4.1.2.4", Value: 104},
		{OID: "1.3.6.1.2.1.17.1.4.1.2.8", Value: 108},
	})
	// Q-BRIDGE-MIB (VLAN 1):
	// - routerMAC & directMAC seen on uplink bridgePort 1 (gi1)
	// - nasMAC seen on access bridgePort 3 (gi3)
	// - officePCMAC seen on bridgePort 4 (gi4) — overridden by ManualDeviceLink to unmanaged-office-sw!
	// - apMAC, iphoneMAC, AND iotPlugMAC ALL seen on trunk bridgePort 8 (gi8)!
	walker.setSubtree("zyxel-sw", OIDDot1qTpFdbTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(routerMAC), Value: 1},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(routerMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(directMAC), Value: 1},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(directMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(nasMAC), Value: 3},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(nasMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(officePCMAC), Value: 4},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(officePCMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(apMAC), Value: 8},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(apMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(iphoneMAC), Value: 8},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(iphoneMAC), Value: 3},

		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + macOID(iotPlugMAC), Value: 8},
		{OID: "1.3.6.1.2.1.17.7.1.2.2.1.3.1." + macOID(iotPlugMAC), Value: 3},
	})
	// Switch LLDP-MIB:
	// - localPort 1 sees router "jelly" (port eth3)
	// - localPort 8 sees Zyxel AP "zyxel-ap" (port eth0, chassis apMAC)
	walker.setSubtree("zyxel-sw", OIDLLDPRemTable, []SNMPVar{
		{OID: "1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Value: 4},
		{OID: "1.0.8802.1.1.2.1.4.1.1.5.0.1.1", Value: mustMACBytes(routerMAC)},
		{OID: "1.0.8802.1.1.2.1.4.1.1.6.0.1.1", Value: 5},
		{OID: "1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Value: "eth3"},
		{OID: "1.0.8802.1.1.2.1.4.1.1.9.0.1.1", Value: "jelly"},

		{OID: "1.0.8802.1.1.2.1.4.1.1.4.0.8.1", Value: 4},
		{OID: "1.0.8802.1.1.2.1.4.1.1.5.0.8.1", Value: mustMACBytes(apMAC)},
		{OID: "1.0.8802.1.1.2.1.4.1.1.6.0.8.1", Value: 5},
		{OID: "1.0.8802.1.1.2.1.4.1.1.7.0.8.1", Value: "eth0"},
		{OID: "1.0.8802.1.1.2.1.4.1.1.9.0.8.1", Value: "Zyxel NWA50AX"},
	})

	// Zyxel AP IF-MIB + Zyxel Enterprise Wireless Station Table (1.3.6.1.4.1.890.1.15.3.5.1)
	walker.setSubtree("zyxel-ap", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.1", Value: "eth0"},
		{OID: "1.3.6.1.2.1.2.2.1.6.1", Value: mustMACBytes(apMAC)},
		{OID: "1.3.6.1.2.1.2.2.1.8.1", Value: 1},
		{OID: "1.3.6.1.2.1.2.2.1.5.1", Value: uint32(1_000_000_000)},
	})
	walker.setSubtree("zyxel-ap", OIDZyxelWLANStationTable, []SNMPVar{
		// Station 1: Alice iPhone on HomeWiFi-5G, 5GHz, -54 dBm
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.1.1", Value: 1},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.1", Value: mustMACBytes(iphoneMAC)},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.1", Value: "HomeWiFi-5G"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.1", Value: -54},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.1", Value: "5GHz"},

		// Station 2: Smart plug on HomeIoT, 2.4GHz (via channel 6), -71 dBm
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.1.2", Value: 2},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.2", Value: mustMACBytes(iotPlugMAC)},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.2", Value: "HomeIoT"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.2", Value: -71},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.2", Value: 6},
	})

	// Subscribe to EventTopologyUpdated on the bus.
	evCh, unsub := evBus.Subscribe(bus.EventTopologyUpdated)
	defer unsub()

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	curTime := now

	eng := NewEngine(mgr, stores, evBus,
		WithSNMPWalker(walker),
		WithRouterMACs(routerMAC),
		WithNowFunc(func() time.Time {
			timeMu.Lock()
			defer timeMu.Unlock()
			return curTime
		}),
		WithBandwidthLookup(func(deviceID, mac, ip string) (float64, float64) {
			if deviceID == "dev-nas" {
				return 125_000_000, 40_000_000
			}
			if deviceID == "dev-iphone" {
				return 12_000_000, 3_000_000
			}
			return 0, 0
		}),
	)

	// Trigger initial SNMP poll and graph build.
	if err := eng.TriggerPoll(ctx); err != nil {
		t.Fatalf("TriggerPoll failed: %v", err)
	}

	// Verify EventTopologyUpdated was emitted.
	select {
	case ev := <-evCh:
		if ev.Type != bus.EventTopologyUpdated {
			t.Fatalf("unexpected event type: %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for EventTopologyUpdated")
	}

	g := eng.Graph()
	if g == nil {
		t.Fatalf("Graph() returned nil")
	}

	// Verify graph is strictly acyclic and every non-root node has exactly 1 parent edge.
	assertAcyclicTree(t, g)

	// Verify duplicate infra device "dev-sw" (same IP/MAC as zyxel-sw) was NOT duplicated as a separate client node.
	if _, exists := g.NodeByID("device:dev-sw"); exists {
		t.Errorf("infra node zyxel-sw should not be duplicated as device:dev-sw")
	}

	// 1. Verify hierarchy: internet -> router -> net:lan -> infra:zyxel-sw -> infra:zyxel-ap
	assertSingleEdge(t, g, "router", func(e GraphEdge) {
		if e.Source != "internet" || e.Kind != EdgeKindWAN || e.Port != "eth1" {
			t.Errorf("unexpected WAN edge: %+v", e)
		}
	})
	assertSingleEdge(t, g, "net:lan", func(e GraphEdge) {
		if e.Source != "router" || e.Kind != EdgeKindInterface || e.Port != "eth3" {
			t.Errorf("unexpected LAN interface edge: %+v", e)
		}
	})
	assertSingleEdge(t, g, "infra:zyxel-sw", func(e GraphEdge) {
		if e.Source != "net:lan" || e.Kind != EdgeKindUplink || e.SourceType != SourceLLDP || e.SpeedMbps != 2500 {
			t.Errorf("unexpected switch uplink edge: %+v", e)
		}
	})
	assertSingleEdge(t, g, "infra:zyxel-ap", func(e GraphEdge) {
		if e.Source != "infra:zyxel-sw" || e.Kind != EdgeKindUplink || e.SourceType != SourceLLDP || e.SpeedMbps != 1000 {
			t.Errorf("expected zyxel-ap uplink via LLDP from zyxel-sw at 1000Mbps, got %+v", e)
		}
		if e.RemotePort != "eth0" || !strings.Contains(e.Port, "gi8") {
			t.Errorf("expected switch port gi8 -> AP eth0, got port=%q remote=%q", e.Port, e.RemotePort)
		}
	})

	// 2. Verify wired client (TrueNAS) mapped to exact switch access port gi3 with speed & label!
	assertSingleEdge(t, g, "device:dev-nas", func(e GraphEdge) {
		if e.Source != "infra:zyxel-sw" || e.Kind != EdgeKindWired || e.SourceType != SourceSNMP {
			t.Errorf("unexpected NAS edge: %+v", e)
		}
		if e.Port != "gi3 (NAS)" {
			t.Errorf("expected NAS on port 'gi3 (NAS)', got %q", e.Port)
		}
		if e.SpeedMbps != 1000 {
			t.Errorf("expected NAS speed 1000 Mbps, got %d", e.SpeedMbps)
		}
		if e.RxBps != 125_000_000 || e.TxBps != 40_000_000 {
			t.Errorf("expected live bandwidth on NAS edge, got rx=%v tx=%v", e.RxBps, e.TxBps)
		}
	})

	// 3. TRUNK DISAMBIGUATION: Wi-Fi client (iphone) seen on BOTH switch trunk port 8 AND AP wireless table
	// MUST attach ONLY to infra:zyxel-ap with SSID/Band/RSSI metadata — NEVER duplicated onto switch!
	assertSingleEdge(t, g, "device:dev-iphone", func(e GraphEdge) {
		if e.Source != "infra:zyxel-ap" {
			t.Fatalf("trunk disambiguation failed: iphone attached to %q instead of infra:zyxel-ap", e.Source)
		}
		if e.Kind != EdgeKindWiFi || e.SourceType != SourceSNMP {
			t.Errorf("expected wifi/snmp edge for iphone, got %+v", e)
		}
		if e.SSID != "HomeWiFi-5G" || e.Band != "5GHz" || e.RSSI != -54 {
			t.Errorf("unexpected Wi-Fi metadata for iphone: ssid=%q band=%q rssi=%d", e.SSID, e.Band, e.RSSI)
		}
	})

	// Unknown IoT Wi-Fi device also attaches ONLY to infra:zyxel-ap (not switch port 8).
	assertSingleEdge(t, g, "unknown:"+iotPlugMAC, func(e GraphEdge) {
		if e.Source != "infra:zyxel-ap" || e.Kind != EdgeKindWiFi {
			t.Fatalf("expected smart-plug attached to zyxel-ap via wifi, got %+v", e)
		}
		if e.SSID != "HomeIoT" || e.Band != "2.4GHz" || e.RSSI != -71 {
			t.Errorf("unexpected Wi-Fi metadata for smart-plug: ssid=%q band=%q rssi=%d", e.SSID, e.Band, e.RSSI)
		}
	})

	// 4. MANUAL OVERRIDE: office-pc seen on switch port 4 FDB is overridden cleanly to unmanaged-office-sw!
	assertSingleEdge(t, g, "infra:unmanaged-office-sw", func(e GraphEdge) {
		if e.Source != "infra:zyxel-sw" || e.Kind != EdgeKindUplink || e.SourceType != SourceManual {
			t.Errorf("unexpected unmanaged switch uplink edge: %+v", e)
		}
	})
	assertSingleEdge(t, g, "device:dev-office-pc", func(e GraphEdge) {
		if e.Source != "infra:unmanaged-office-sw" || e.Kind != EdgeKindWired || e.SourceType != SourceManual || e.Port != "Port 2" {
			t.Errorf("expected manual override for office-pc onto unmanaged-office-sw Port 2, got %+v", e)
		}
	})

	// 5. Router-side direct device (seen only on switch uplink port gi1) must NOT attach to switch uplink port;
	// it must fall back cleanly to net:lan!
	assertSingleEdge(t, g, "device:dev-direct", func(e GraphEdge) {
		if e.Source != "net:lan" || e.SourceType != SourceInferred {
			t.Errorf("expected direct-box on net:lan (not switch uplink port), got %+v", e)
		}
	})

	// 6. Verify port label lookup when PortLabels keys match port name (e.g. "gi3": "NAS Server").
	_, err := mgr.Mutate(ctx, "test", "label gi3", func(s *model.DesiredState) error {
		s.Topology.InfraNodes[0].PortLabels["gi3"] = "NAS Server"
		return nil
	})
	if err != nil {
		t.Fatalf("mutate port label: %v", err)
	}
	g2 := eng.Rebuild(ctx)
	assertSingleEdge(t, g2, "device:dev-nas", func(e GraphEdge) {
		if e.Port != "gi3 (NAS Server)" {
			t.Errorf("expected formatted port label 'gi3 (NAS Server)', got %q", e.Port)
		}
	})

	// 7. Verify identical Rebuild does NOT emit redundant EventTopologyUpdated.
	// Drain previous rebuild event first.
	for len(evCh) > 0 {
		<-evCh
	}
	eng.Rebuild(ctx)
	select {
	case ev := <-evCh:
		t.Errorf("expected no EventTopologyUpdated on unchanged graph, got %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestPollInfraNode_ZyxelWLANAndGracefulDegradation(t *testing.T) {
	ctx := context.Background()
	walker := newFakeSNMPWalker()
	apNode := model.InfraNode{
		ID:           "ap-wax",
		Name:         "Zyxel WAX630S",
		Kind:         "ap",
		Vendor:       "zyxel",
		ManagementIP: "192.168.0.5",
		SNMPEnabled:  true,
	}

	// Standard IF-MIB + Zyxel NWA/WAX Enterprise WLAN Station Table (1.3.6.1.4.1.890.1.15.3.5.1).
	walker.setSubtree("ap-wax", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.1", Value: "eth0"},
		{OID: "1.3.6.1.2.1.2.2.1.8.1", Value: 1},
		{OID: "1.3.6.1.2.1.2.2.1.5.1", Value: uint32(1_000_000_000)},
	})
	walker.setSubtree("ap-wax", OIDZyxelWLANStationTable, []SNMPVar{
		// Station 1: ASCII MAC, string band, negative dBm RSSI
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.1.1", Value: 1},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.1", Value: "de:ad:be:ef:00:01"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.1", Value: "GuestWiFi"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.1", Value: -63},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.1", Value: "5GHz"},
		// Station 2: raw 6-byte MAC, numeric channel (36 -> 5GHz), positive magnitude RSSI (58 -> -58 dBm)
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.1.2", Value: 2},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.2", Value: mustMACBytes("de:ad:be:ef:00:02")},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.2", Value: "HomeWiFi-5G"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.2", Value: 58},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.2", Value: 36},
	})

	res, err := PollInfraNode(ctx, walker, apNode)
	if err != nil {
		t.Fatalf("PollInfraNode failed: %v", err)
	}
	if !res.Online {
		t.Fatalf("expected AP online")
	}
	if len(res.WiFiClients) != 2 {
		t.Fatalf("expected 2 Wi-Fi clients, got %+v", res.WiFiClients)
	}
	c0 := res.WiFiClients[0]
	if c0.MAC != "de:ad:be:ef:00:01" || c0.SSID != "GuestWiFi" || c0.RSSI != -63 || c0.Band != "5GHz" {
		t.Errorf("unexpected Wi-Fi client[0]: %+v", c0)
	}
	c1 := res.WiFiClients[1]
	if c1.MAC != "de:ad:be:ef:00:02" || c1.SSID != "HomeWiFi-5G" || c1.RSSI != -58 || c1.Band != "5GHz" {
		t.Errorf("unexpected Wi-Fi client[1]: %+v", c1)
	}

	// Empty WLAN table -> graceful degradation (no error, Online=true, 0 WiFiClients).
	walker.setSubtree("ap-wax", OIDZyxelWLANStationTable, nil)
	res2, err := PollInfraNode(ctx, walker, apNode)
	if err != nil {
		t.Fatalf("PollInfraNode with empty WLAN MIB should not error: %v", err)
	}
	if !res2.Online || len(res2.WiFiClients) != 0 {
		t.Errorf("expected Online=true with 0 clients, got online=%v clients=%+v", res2.Online, res2.WiFiClients)
	}
}

func TestTopologyEngine_UnreachableNodeDegradesGracefully(t *testing.T) {
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Topology.InfraNodes = []model.InfraNode{
		{
			ID:           "dead-sw",
			Name:         "Unreachable Switch",
			Kind:         "switch",
			Vendor:       "zyxel",
			ManagementIP: "192.168.0.250",
			ParentNodeID: "router",
			SNMPEnabled:  true,
		},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	walker := newFakeSNMPWalker()
	walker.setError("dead-sw", errors.New("request timeout"))

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(walker))
	if err := eng.TriggerPoll(context.Background()); err != nil {
		t.Fatalf("TriggerPoll should not fail on unreachable node: %v", err)
	}

	g := eng.CurrentGraph()
	nd, ok := g.NodeByID("infra:dead-sw")
	if !ok {
		t.Fatalf("expected infra:dead-sw node in graph")
	}
	if nd.Online {
		t.Errorf("expected unreachable switch to have Online=false")
	}
	if len(g.Warnings) == 0 {
		t.Errorf("expected non-empty Warnings for unreachable switch")
	}
	assertAcyclicTree(t, g)
}

func TestTopologyEngine_PortTrafficDeltaRates(t *testing.T) {
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Devices = []model.Device{
		{ID: "d1", Hostname: "srv1", MACs: []string{"aa:bb:cc:11:22:33"}, Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.50"}}},
	}
	st.Topology.InfraNodes = []model.InfraNode{
		{ID: "sw1", Name: "Zyxel SW", Kind: "switch", Vendor: "zyxel", ManagementIP: "192.168.0.2", ParentNodeID: "router", SNMPEnabled: true},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	walker := newFakeSNMPWalker()
	walker.setSubtree("sw1", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.2", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.2", Value: uint64(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.2", Value: uint64(2000)},
	})
	walker.setSubtree("sw1", OIDDot1dTpFdbTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.17.4.3.1.2." + macOID("aa:bb:cc:11:22:33"), Value: 2},
		{OID: "1.3.6.1.2.1.17.4.3.1.3." + macOID("aa:bb:cc:11:22:33"), Value: 3},
	})

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(walker))
	if err := eng.TriggerPoll(context.Background()); err != nil {
		t.Fatalf("first poll failed: %v", err)
	}

	// Simulate 10 seconds later with +125,000 bytes in (= 100 kbps) and +250,000 bytes out (= 200 kbps).
	eng.mu.Lock()
	snap := eng.prevCounts["sw1:2"]
	snap.at = snap.at.Add(-10 * time.Second)
	eng.prevCounts["sw1:2"] = snap
	eng.mu.Unlock()

	walker.setSubtree("sw1", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.2", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.2", Value: uint64(126_000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.2", Value: uint64(252_000)},
	})

	if err := eng.TriggerPoll(context.Background()); err != nil {
		t.Fatalf("second poll failed: %v", err)
	}

	g := eng.CurrentGraph()
	assertSingleEdge(t, g, "device:d1", func(e GraphEdge) {
		// Switch port InOctets (+125kB/10s = ~100kbps) is client upload (TX);
		// Switch port OutOctets (+250kB/10s = ~200kbps) is client download (RX).
		if e.RxBps <= 0 || e.TxBps <= 0 {
			t.Errorf("expected positive SNMP counter delta bps on wired client edge, got rx=%v tx=%v", e.RxBps, e.TxBps)
		}
		if e.RxBps <= e.TxBps {
			t.Errorf("expected swapped client download RxBps (~200kbps from OutOctets) > upload TxBps (~100kbps from InOctets), got rx=%v tx=%v", e.RxBps, e.TxBps)
		}
	})
}

func TestTopologyEngine_TrunkDisambiguationWithoutLLDP(t *testing.T) {
	const (
		wifiClientMAC = "aa:bb:cc:dd:01:01"
		roamingMAC    = "aa:bb:cc:dd:01:02"
		wiredMAC      = "aa:bb:cc:dd:01:03"
	)

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Devices = []model.Device{
		{ID: "wifi1", Hostname: "laptop", MACs: []string{wifiClientMAC}, Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.61"}}},
		{ID: "wired1", Hostname: "printer", MACs: []string{wiredMAC}, Reservations: []model.Reservation{{NetworkID: "lan", IPv4: "192.168.0.63"}}},
	}
	st.Topology.InfraNodes = []model.InfraNode{
		{ID: "sw", Name: "Zyxel Switch", Kind: "switch", Vendor: "zyxel", ManagementIP: "192.168.0.2", ParentNodeID: "router", SNMPEnabled: true},
		{ID: "ap", Name: "Zyxel AP", Kind: "ap", Vendor: "zyxel", ManagementIP: "192.168.0.3", ParentNodeID: "sw", SNMPEnabled: true},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	walker := newFakeSNMPWalker()

	// No LLDP-MIB entries on switch! Only IF-MIB + BRIDGE-MIB FDB.
	// Switch port 8 sees BOTH wifiClientMAC (claimed by AP) and roamingMAC (stale FDB on same AP trunk port).
	// Switch port 2 sees wiredMAC (access port).
	walker.setSubtree("sw", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.2", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.1.8", Value: "gi8"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.8", Value: uint32(1000)},
	})
	walker.setSubtree("sw", OIDDot1dTpFdbTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.17.4.3.1.2." + macOID(wiredMAC), Value: 2},
		{OID: "1.3.6.1.2.1.17.4.3.1.3." + macOID(wiredMAC), Value: 3},
		{OID: "1.3.6.1.2.1.17.4.3.1.2." + macOID(wifiClientMAC), Value: 8},
		{OID: "1.3.6.1.2.1.17.4.3.1.3." + macOID(wifiClientMAC), Value: 3},
		{OID: "1.3.6.1.2.1.17.4.3.1.2." + macOID(roamingMAC), Value: 8},
		{OID: "1.3.6.1.2.1.17.4.3.1.3." + macOID(roamingMAC), Value: 3},
	})

	// AP reports wifiClientMAC via Zyxel Wireless MIB.
	walker.setSubtree("ap", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.1", Value: "eth0"},
		{OID: "1.3.6.1.2.1.2.2.1.8.1", Value: 1},
	})
	walker.setSubtree("ap", OIDZyxelWLANStationTable, []SNMPVar{
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.1.1", Value: 1},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.1", Value: mustMACBytes(wifiClientMAC)},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.1", Value: "CorpWiFi"},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.1", Value: -49},
		{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.1", Value: "6GHz"},
	})

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(walker))
	if err := eng.TriggerPoll(context.Background()); err != nil {
		t.Fatalf("TriggerPoll failed: %v", err)
	}
	g := eng.CurrentGraph()
	assertAcyclicTree(t, g)

	assertSingleEdge(t, g, "device:wifi1", func(e GraphEdge) {
		if e.Source != "infra:ap" || e.Kind != EdgeKindWiFi || e.Band != "6GHz" || e.RSSI != -49 {
			t.Errorf("expected wifi1 on infra:ap (6GHz, -49), got %+v", e)
		}
	})
	assertSingleEdge(t, g, "device:wired1", func(e GraphEdge) {
		if e.Source != "infra:sw" || e.Port != "gi2" {
			t.Errorf("expected wired1 on infra:sw gi2, got %+v", e)
		}
	})
	// roamingMAC on trunk port 8 must NOT be attached directly to infra:sw!
	if _, exists := g.NodeByID("unknown:" + roamingMAC); exists {
		for _, e := range g.EdgesTo("unknown:" + roamingMAC) {
			if e.Source == "infra:sw" {
				t.Errorf("trunk port 8 leaked roamingMAC onto infra:sw: %+v", e)
			}
		}
	}
}

func TestTopologyEngine_StartStopAndPassiveLLDPReactiveRebuild(t *testing.T) {
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Topology = model.TopologyConfig{
		LLDPEnabled:     true,
		PollIntervalSec: 300,
		InfraNodes: []model.InfraNode{
			{ID: "sw1", Name: "zyxel-edge", Kind: "switch", Vendor: "zyxel", ManagementIP: "192.168.0.2"},
		},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	evCh, unsub := evBus.Subscribe(bus.EventTopologyUpdated)
	defer unsub()

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(newFakeSNMPWalker()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng.Start(ctx)
	defer eng.Stop()

	// Drain initial startup event.
	select {
	case <-evCh:
	case <-time.After(time.Second):
		t.Fatal("expected initial EventTopologyUpdated on Start")
	}

	// Inject passive LLDP frame heard on eth3 from zyxel-edge.
	swMAC := net.HardwareAddr{0xcc, 0x5d, 0x4e, 0x99, 0x88, 0x77}
	frame := buildLLDPEthernetFrame(swMAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, swMAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi24")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x78}),
		buildTLV(lldpTLVSysName, []byte("zyxel-edge")),
		buildMgmtAddrTLV(net.ParseIP("192.168.0.2")),
	)
	if _, err := eng.LLDPListener().InjectFrame("eth3", frame); err != nil {
		t.Fatalf("InjectFrame failed: %v", err)
	}

	// Expect reactive EventTopologyUpdated reflecting LLDP uplink on eth3 -> gi24.
	select {
	case <-evCh:
	case <-time.After(time.Second):
		t.Fatal("expected reactive EventTopologyUpdated after passive LLDP frame")
	}

	g := eng.CurrentGraph()
	assertSingleEdge(t, g, "infra:sw1", func(e GraphEdge) {
		if e.Source != "net:lan" || e.SourceType != SourceLLDP || e.Port != "eth3" || e.RemotePort != "gi24" {
			t.Errorf("expected LLDP uplink eth3 -> gi24, got %+v", e)
		}
	})
}

func TestTopologyResolver_OrphanedDiscoveredDeviceIDAndRootlessAPHierarchy(t *testing.T) {
	const orphanMAC = "aa:bb:cc:dd:ee:77"

	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	// Rootless AP with a child mesh AP pointing to it via ParentNodeID (no switches, no LLDP).
	st.Topology.InfraNodes = []model.InfraNode{
		{ID: "ap-root", Name: "Main AP", Kind: "ap", ManagementIP: "192.168.0.10"},
		{ID: "ap-mesh", Name: "Mesh AP", Kind: "ap", ManagementIP: "192.168.0.11", ParentNodeID: "ap-root"},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	ctx := context.Background()

	// Seed a discovered device whose DeviceID points to a deleted device.
	if err := stores.Telemetry.UpsertDiscovered(ctx, model.DiscoveredDevice{
		MAC:              orphanMAC,
		LastIPv4:         "192.168.0.177",
		ObservedHostname: "orphan-box",
		NetworkID:        "lan",
		Interface:        "eth3",
		FirstSeen:        time.Now().UTC(),
		LastSeen:         time.Now().UTC(),
		Online:           true,
		DeviceID:         "deleted-dev-id",
	}); err != nil {
		t.Fatalf("seed orphaned discovered device: %v", err)
	}

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(newFakeSNMPWalker()))
	g := eng.Rebuild(ctx)
	assertAcyclicTree(t, g)

	// Orphaned discovered device must still render as unknown:<mac>.
	if nd, ok := g.NodeByID("unknown:" + orphanMAC); !ok || nd.Name != "orphan-box" {
		t.Fatalf("expected orphaned discovered device to render as unknown:%s, got ok=%v node=%+v", orphanMAC, ok, nd)
	}

	// Rootless AP must be promoted before Step 4c so ap-mesh attaches to infra:ap-root, not net:lan.
	assertSingleEdge(t, g, "infra:ap-root", func(e GraphEdge) {
		if e.Source != "net:lan" {
			t.Errorf("expected ap-root on net:lan, got %+v", e)
		}
	})
	assertSingleEdge(t, g, "infra:ap-mesh", func(e GraphEdge) {
		if e.Source != "infra:ap-root" {
			t.Errorf("expected ap-mesh attached to infra:ap-root, got %+v", e)
		}
	})
}

func TestTopologyEngine_DoubleStartGuardAndLLDPConfigReconcile(t *testing.T) {
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "nonexistent-lldp-a", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Topology.LLDPEnabled = true
	st.Topology.PollIntervalSec = 300

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(newFakeSNMPWalker()))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Double Start must be a safe no-op.
	eng.Start(ctx)
	eng.Start(ctx)
	defer eng.Stop()

	if warns := eng.LLDPListener().Warnings(); len(warns) == 0 || !strings.Contains(warns[0], "nonexistent-lldp-a") {
		t.Fatalf("expected initial LLDP warning for nonexistent-lldp-a, got %v", warns)
	}

	evCh, unsub := evBus.Subscribe(bus.EventTopologyUpdated)
	defer unsub()

	// Disable LLDP via config apply -> EventConfigApplied reconciles LLDP interfaces and clears warnings.
	if _, err := mgr.Mutate(ctx, "test", "disable lldp", func(s *model.DesiredState) error {
		s.Topology.LLDPEnabled = false
		return nil
	}); err != nil {
		t.Fatalf("disable lldp: %v", err)
	}

	select {
	case <-evCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventTopologyUpdated after LLDP config change")
	}

	if warns := eng.LLDPListener().Warnings(); len(warns) != 0 {
		t.Fatalf("expected LLDP warnings cleared after disabling LLDP, got %v", warns)
	}
}

func TestSNMPPoll_APKindAliasesAndLLDPLocalChassisID(t *testing.T) {
	ctx := context.Background()

	// 1. AP kind aliases ("access_point", "wifi") must poll OIDZyxelWLANStationTable.
	for _, kind := range []string{"access_point", "wifi", "AP"} {
		t.Run("kind_"+kind, func(t *testing.T) {
			walker := newFakeSNMPWalker()
			apNode := model.InfraNode{
				ID:           "ap-alias",
				Name:         "Office AP",
				Kind:         kind,
				Vendor:       "zyxel",
				ManagementIP: "192.168.0.6",
				SNMPEnabled:  true,
			}
			walker.setSubtree("ap-alias", OIDIfTable, []SNMPVar{
				{OID: "1.3.6.1.2.1.2.2.1.2.1", Value: "eth0"},
				{OID: "1.3.6.1.2.1.2.2.1.8.1", Value: 1},
			})
			walker.setSubtree("ap-alias", OIDZyxelWLANStationTable, []SNMPVar{
				{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.2.1", Value: mustMACBytes("aa:bb:cc:dd:ee:44")},
				{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.3.1", Value: "Office5G"},
				{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.4.1", Value: -55},
				{OID: "1.3.6.1.4.1.890.1.15.3.5.1.1.5.1", Value: "5GHz"},
			})

			res, err := PollInfraNode(ctx, walker, apNode)
			if err != nil {
				t.Fatalf("PollInfraNode(%s): %v", kind, err)
			}
			if len(res.WiFiClients) != 1 || res.WiFiClients[0].MAC != "aa:bb:cc:dd:ee:44" {
				t.Fatalf("expected 1 WiFi client for kind %q, got %+v", kind, res.WiFiClients)
			}
		})
	}

	// 2. decodeSNMPChassisOrPort must not treat 6-byte ASCII local IDs (e.g. subtype 7 "core01") as binary MACs.
	id, mac := decodeSNMPChassisOrPort(7, []byte("core01"), true)
	if id != "core01" || mac != "" {
		t.Errorf("subtype 7 []byte(\"core01\") = (%q, %q), want (\"core01\", \"\")", id, mac)
	}
	id, mac = decodeSNMPChassisOrPort(5, []byte("eth0.1"), false)
	if id != "eth0.1" || mac != "" {
		t.Errorf("port subtype 5 []byte(\"eth0.1\") = (%q, %q), want (\"eth0.1\", \"\")", id, mac)
	}
	id, mac = decodeSNMPChassisOrPort(7, []byte("AA:BB:CC:11:22:33"), true)
	if id != "aa:bb:cc:11:22:33" || mac != "aa:bb:cc:11:22:33" {
		t.Errorf("subtype 7 formatted MAC = (%q, %q), want aa:bb:cc:11:22:33", id, mac)
	}
	id, mac = decodeSNMPChassisOrPort(4, []byte{0xcc, 0x5d, 0x4e, 0x01, 0x02, 0x03}, true)
	if id != "cc:5d:4e:01:02:03" || mac != "cc:5d:4e:01:02:03" {
		t.Errorf("chassis subtype 4 binary MAC = (%q, %q), want cc:5d:4e:01:02:03", id, mac)
	}
	id, mac = decodeSNMPChassisOrPort(0, []byte{0xcc, 0x5d, 0x4e, 0x04, 0x05, 0x06}, true)
	if id != "cc:5d:4e:04:05:06" || mac != "cc:5d:4e:04:05:06" {
		t.Errorf("chassis subtype 0 binary MAC = (%q, %q), want cc:5d:4e:04:05:06", id, mac)
	}
	id, mac = decodeSNMPChassisOrPort(3, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, false)
	if id != "00:11:22:33:44:55" || mac != "00:11:22:33:44:55" {
		t.Errorf("port subtype 3 binary MAC = (%q, %q), want 00:11:22:33:44:55", id, mac)
	}

	// End-to-end check through parseLLDPRemTable via PollInfraNode.
	walker := newFakeSNMPWalker()
	swNode := model.InfraNode{ID: "sw-lldp", Name: "Edge Switch", Kind: "switch", ManagementIP: "192.168.0.7", SNMPEnabled: true}
	walker.setSubtree("sw-lldp", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.1", Value: "gi1"},
		{OID: "1.3.6.1.2.1.2.2.1.8.1", Value: 1},
	})
	walker.setSubtree("sw-lldp", OIDLLDPRemTable, []SNMPVar{
		{OID: "1.0.8802.1.1.2.1.4.1.1.4.0.1.1", Value: 7}, // lldpRemChassisIdSubtype = local
		{OID: "1.0.8802.1.1.2.1.4.1.1.5.0.1.1", Value: []byte("core01")},
		{OID: "1.0.8802.1.1.2.1.4.1.1.6.0.1.1", Value: 5}, // lldpRemPortIdSubtype = interfaceName
		{OID: "1.0.8802.1.1.2.1.4.1.1.7.0.1.1", Value: []byte("eth0.1")},
		{OID: "1.0.8802.1.1.2.1.4.1.1.9.0.1.1", Value: "core01"},
	})
	res, err := PollInfraNode(ctx, walker, swNode)
	if err != nil {
		t.Fatalf("PollInfraNode(sw-lldp): %v", err)
	}
	if len(res.LLDPNeighbors) != 1 {
		t.Fatalf("expected 1 LLDP neighbor, got %+v", res.LLDPNeighbors)
	}
	nb := res.LLDPNeighbors[0]
	if nb.RemoteChassisID != "core01" || nb.RemoteChassisMAC != "" || nb.RemotePortID != "eth0.1" {
		t.Errorf("unexpected decoded LLDP neighbor: %+v", nb)
	}
}

func TestTopologyEngine_DisableSNMPClearsStalePollState(t *testing.T) {
	ctx := context.Background()
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Topology.InfraNodes = []model.InfraNode{
		{ID: "sw1", Name: "Zyxel SW", Kind: "switch", Vendor: "zyxel", ManagementIP: "192.168.0.2", ParentNodeID: "router", SNMPEnabled: true},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	walker := newFakeSNMPWalker()
	walker.setSubtree("sw1", OIDIfTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.2.2.1.2.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.2.2.1.8.2", Value: 1},
	})
	walker.setSubtree("sw1", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.2", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.2", Value: uint64(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.2", Value: uint64(2000)},
	})

	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(walker))
	if err := eng.TriggerPoll(ctx); err != nil {
		t.Fatalf("first poll: %v", err)
	}
	eng.mu.Lock()
	snap := eng.prevCounts["sw1:2"]
	snap.at = snap.at.Add(-10 * time.Second)
	eng.prevCounts["sw1:2"] = snap
	eng.mu.Unlock()

	walker.setSubtree("sw1", OIDIfXTable, []SNMPVar{
		{OID: "1.3.6.1.2.1.31.1.1.1.1.2", Value: "gi2"},
		{OID: "1.3.6.1.2.1.31.1.1.1.15.2", Value: uint32(1000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.6.2", Value: uint64(51_000)},
		{OID: "1.3.6.1.2.1.31.1.1.1.10.2", Value: uint64(102_000)},
	})
	if err := eng.TriggerPoll(ctx); err != nil {
		t.Fatalf("second poll: %v", err)
	}
	if ts := eng.TelemetrySnapshot(); len(ts.SwitchPorts) != 1 {
		t.Fatalf("expected 1 switch port in telemetry snapshot while SNMP enabled, got %+v", ts.SwitchPorts)
	}

	// Disable SNMP on sw1 while keeping sw1 configured as an InfraNode.
	if _, err := mgr.Mutate(ctx, "test", "disable snmp on sw1", func(s *model.DesiredState) error {
		s.Topology.InfraNodes[0].SNMPEnabled = false
		return nil
	}); err != nil {
		t.Fatalf("disable snmp: %v", err)
	}
	if err := eng.TriggerPoll(ctx); err != nil {
		t.Fatalf("poll after snmp disable: %v", err)
	}

	eng.mu.RLock()
	pollCount := len(eng.pollResults)
	prevCount := len(eng.prevCounts)
	rateCount := len(eng.portRates)
	eng.mu.RUnlock()
	if pollCount != 0 || prevCount != 0 || rateCount != 0 {
		t.Fatalf("expected stale SNMP maps cleared after disabling SNMP, got pollResults=%d prevCounts=%d portRates=%d", pollCount, prevCount, rateCount)
	}
	if ts := eng.TelemetrySnapshot(); len(ts.SwitchPorts) != 0 {
		t.Fatalf("expected empty switch ports in telemetry snapshot after disabling SNMP, got %+v", ts.SwitchPorts)
	}
}

func TestLLDPListener_ReconcileClearsStaleNeighborsAndEdges(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Unit-level: Reconcile removes cached neighbors whose Interface is no longer in desired.
	l := NewLLDPListener(nil, nil)
	sw1MAC := net.HardwareAddr{0xcc, 0x5d, 0x4e, 0x11, 0x22, 0x33}
	sw2MAC := net.HardwareAddr{0xcc, 0x5d, 0x4e, 0x44, 0x55, 0x66}
	frame1 := buildLLDPEthernetFrame(sw1MAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, sw1MAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi1")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x78}),
		buildTLV(lldpTLVSysName, []byte("sw-eth3")),
	)
	frame2 := buildLLDPEthernetFrame(sw2MAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, sw2MAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi2")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x78}),
		buildTLV(lldpTLVSysName, []byte("sw-eth4")),
	)
	if _, err := l.InjectFrame("eth3", frame1); err != nil {
		t.Fatalf("InjectFrame eth3: %v", err)
	}
	if _, err := l.InjectFrame("eth4", frame2); err != nil {
		t.Fatalf("InjectFrame eth4: %v", err)
	}
	if got := l.Neighbors(); len(got) != 2 {
		t.Fatalf("expected 2 cached LLDP neighbors, got %d", len(got))
	}

	// Remove eth3 from desired -> only eth4 neighbor remains.
	l.Reconcile(ctx, []string{"eth4"})
	got := l.Neighbors()
	if len(got) != 1 || got[0].Interface != "eth4" {
		t.Fatalf("expected only eth4 neighbor after removing eth3, got %+v", got)
	}

	// Disable LLDP (empty desired) -> all cached neighbors cleared.
	l.Reconcile(ctx, nil)
	if got := l.Neighbors(); len(got) != 0 {
		t.Fatalf("expected 0 neighbors after Reconcile(nil), got %+v", got)
	}

	// 2. Engine-level: disabling LLDP clears stale LLDP edge from topology graph immediately.
	st := model.DefaultDesiredState()
	st.Networks = []model.Network{
		{ID: "lan", Name: "LAN", Interface: "eth3", Enabled: true, IPv4CIDR: "192.168.0.0/24", IPv4Gateway: "192.168.0.1"},
	}
	st.Topology = model.TopologyConfig{
		LLDPEnabled:     true,
		PollIntervalSec: 300,
		InfraNodes: []model.InfraNode{
			{ID: "sw1", Name: "zyxel-edge", Kind: "switch", Vendor: "zyxel", ManagementIP: "192.168.0.2"},
		},
	}

	mgr, stores, evBus := openTopologyTestEnv(t, st)
	eng := NewEngine(mgr, stores, evBus, WithSNMPWalker(newFakeSNMPWalker()))
	evCh, unsub := evBus.Subscribe(bus.EventTopologyUpdated)
	defer unsub()

	eng.Start(ctx)
	defer eng.Stop()

	// Drain initial startup event.
	select {
	case <-evCh:
	case <-time.After(time.Second):
		t.Fatal("expected initial EventTopologyUpdated")
	}

	edgeFrame := buildLLDPEthernetFrame(sw1MAC, 0,
		buildTLV(lldpTLVChassisID, append([]byte{4}, sw1MAC...)),
		buildTLV(lldpTLVPortID, append([]byte{5}, []byte("gi24")...)),
		buildTLV(lldpTLVTTL, []byte{0x00, 0x78}),
		buildTLV(lldpTLVSysName, []byte("zyxel-edge")),
		buildMgmtAddrTLV(net.ParseIP("192.168.0.2")),
	)
	if _, err := eng.LLDPListener().InjectFrame("eth3", edgeFrame); err != nil {
		t.Fatalf("InjectFrame: %v", err)
	}
	select {
	case <-evCh:
	case <-time.After(time.Second):
		t.Fatal("expected EventTopologyUpdated after InjectFrame")
	}
	assertSingleEdge(t, eng.CurrentGraph(), "infra:sw1", func(e GraphEdge) {
		if e.SourceType != SourceLLDP || e.RemotePort != "gi24" {
			t.Fatalf("expected LLDP edge to sw1, got %+v", e)
		}
	})

	// Disable LLDP -> cached LLDP neighbor is cleared and graph edge drops SourceLLDP immediately.
	if _, err := mgr.Mutate(ctx, "test", "disable lldp", func(s *model.DesiredState) error {
		s.Topology.LLDPEnabled = false
		return nil
	}); err != nil {
		t.Fatalf("disable lldp: %v", err)
	}
	select {
	case <-evCh:
	case <-time.After(2 * time.Second):
		t.Fatal("expected EventTopologyUpdated after disabling LLDP")
	}
	if nbs := eng.LLDPListener().Neighbors(); len(nbs) != 0 {
		t.Fatalf("expected cached LLDP neighbors cleared, got %+v", nbs)
	}
	assertSingleEdge(t, eng.CurrentGraph(), "infra:sw1", func(e GraphEdge) {
		if e.SourceType == SourceLLDP {
			t.Fatalf("expected stale LLDP edge cleared after disabling LLDP, got %+v", e)
		}
	})
}

// --- Graph Assertion Helpers ---

func assertSingleEdge(t *testing.T, g *Graph, targetID string, check func(GraphEdge)) {
	t.Helper()
	edges := g.EdgesTo(targetID)
	if len(edges) != 1 {
		t.Fatalf("expected exactly 1 incoming edge to %q, got %d: %+v", targetID, len(edges), edges)
	}
	check(edges[0])
}

func assertAcyclicTree(t *testing.T, g *Graph) {
	t.Helper()
	nodeSet := make(map[string]bool, len(g.Nodes))
	for _, n := range g.Nodes {
		if nodeSet[n.ID] {
			t.Fatalf("duplicate node ID %q", n.ID)
		}
		nodeSet[n.ID] = true
	}

	adj := make(map[string][]string)
	inDegree := make(map[string]int)
	for _, e := range g.Edges {
		if !nodeSet[e.Source] {
			t.Fatalf("edge %q references missing source node %q", e.ID, e.Source)
		}
		if !nodeSet[e.Target] {
			t.Fatalf("edge %q references missing target node %q", e.ID, e.Target)
		}
		adj[e.Source] = append(adj[e.Source], e.Target)
		inDegree[e.Target]++
		if inDegree[e.Target] > 1 {
			t.Fatalf("node %q has multiple parent edges (in-degree %d)", e.Target, inDegree[e.Target])
		}
	}

	// DFS cycle check + reachability from "internet".
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(g.Nodes))
	var dfs func(u string)
	dfs = func(u string) {
		state[u] = visiting
		for _, v := range adj[u] {
			if state[v] == visiting {
				t.Fatalf("cycle detected involving edge %s -> %s", u, v)
			}
			if state[v] == unvisited {
				dfs(v)
			}
		}
		state[u] = visited
	}

	dfs("internet")
	for _, n := range g.Nodes {
		if state[n.ID] != visited {
			t.Errorf("node %q is disconnected from root 'internet'", n.ID)
		}
	}
}
