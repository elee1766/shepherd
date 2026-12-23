package topology

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/elee1766/shepherd/internal/model"
)

// Standard & Zyxel Enterprise MIB OID prefixes (normalized without leading dot).
const (
	OIDIfTable              = "1.3.6.1.2.1.2.2.1"
	OIDIfXTable             = "1.3.6.1.2.1.31.1.1.1"
	OIDDot1dBridgeAddr      = "1.3.6.1.2.1.17.1.1"
	OIDDot1dBasePortTable   = "1.3.6.1.2.1.17.1.4.1"
	OIDDot1dTpFdbTable      = "1.3.6.1.2.1.17.4.3.1"
	OIDDot1qTpFdbTable      = "1.3.6.1.2.1.17.7.1.2.2.1"
	OIDLLDPLocPortTable     = "1.0.8802.1.1.2.1.3.7.1"
	OIDLLDPRemTable         = "1.0.8802.1.1.2.1.4.1.1"
	OIDZyxelWLANStationTable = "1.3.6.1.4.1.890.1.15.3.5.1"
	OIDZyxelWLANLegacyTable = "1.3.6.1.4.1.890.1.6.22"
)

// SNMPVar represents a single OID/Value binding returned from an SNMP walk.
type SNMPVar struct {
	OID   string
	Type  string
	Value any
}

// SNMPWalker abstracts SNMP subtree walking for production gosnmp and test fixtures.
type SNMPWalker interface {
	Walk(ctx context.Context, node model.InfraNode, rootOID string) ([]SNMPVar, error)
}

// GoSNMPWalker implements SNMPWalker using github.com/gosnmp/gosnmp (SNMP v2c & v3).
type GoSNMPWalker struct {
	Timeout        time.Duration
	Retries        int
	MaxRepetitions uint32
}

// NewGoSNMPWalker creates a GoSNMPWalker with safe defaults for Zyxel switches and APs.
func NewGoSNMPWalker() *GoSNMPWalker {
	return &GoSNMPWalker{
		Timeout:        3 * time.Second,
		Retries:        1,
		MaxRepetitions: 20,
	}
}

func (w *GoSNMPWalker) buildClient(ctx context.Context, node model.InfraNode) (*gosnmp.GoSNMP, error) {
	if strings.TrimSpace(node.ManagementIP) == "" {
		return nil, fmt.Errorf("snmp: infra node %q has empty management_ip", node.ID)
	}
	port := uint16(161)
	if node.SNMPPort > 0 && node.SNMPPort <= 65535 {
		port = uint16(node.SNMPPort)
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	retries := w.Retries
	if retries < 0 {
		retries = 1
	}
	maxReps := w.MaxRepetitions
	if maxReps == 0 {
		maxReps = 20
	}

	g := &gosnmp.GoSNMP{
		Target:         strings.TrimSpace(node.ManagementIP),
		Port:           port,
		Transport:      "udp",
		Context:        ctx,
		Timeout:        timeout,
		Retries:        retries,
		MaxRepetitions: maxReps,
	}

	ver := strings.ToLower(strings.TrimSpace(node.SNMPVersion))
	switch ver {
	case "", "2", "2c", "v2c":
		g.Version = gosnmp.Version2c
		comm := node.SNMPCommunity
		if comm == "" {
			comm = "public"
		}
		g.Community = comm

	case "3", "v3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel

		authProto, err := parseSNMPv3AuthProto(node.SNMPv3AuthProto)
		if err != nil {
			return nil, err
		}
		privProto, err := parseSNMPv3PrivProto(node.SNMPv3PrivProto)
		if err != nil {
			return nil, err
		}

		switch {
		case authProto == gosnmp.NoAuth:
			g.MsgFlags = gosnmp.NoAuthNoPriv
		case privProto == gosnmp.NoPriv:
			g.MsgFlags = gosnmp.AuthNoPriv
		default:
			g.MsgFlags = gosnmp.AuthPriv
		}

		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 node.SNMPv3User,
			AuthenticationProtocol:   authProto,
			AuthenticationPassphrase: node.SNMPv3AuthPass,
			PrivacyProtocol:          privProto,
			PrivacyPassphrase:        node.SNMPv3PrivPass,
		}

	default:
		return nil, fmt.Errorf("snmp: unsupported version %q (use 2c or 3)", node.SNMPVersion)
	}

	return g, nil
}

func parseSNMPv3AuthProto(s string) (gosnmp.SnmpV3AuthProtocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "noauth":
		return gosnmp.NoAuth, nil
	case "md5":
		return gosnmp.MD5, nil
	case "sha", "sha1":
		return gosnmp.SHA, nil
	case "sha224":
		return gosnmp.SHA224, nil
	case "sha256":
		return gosnmp.SHA256, nil
	case "sha384":
		return gosnmp.SHA384, nil
	case "sha512":
		return gosnmp.SHA512, nil
	default:
		return gosnmp.NoAuth, fmt.Errorf("snmp: unsupported v3 auth protocol %q", s)
	}
}

func parseSNMPv3PrivProto(s string) (gosnmp.SnmpV3PrivProtocol, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "nopriv":
		return gosnmp.NoPriv, nil
	case "des":
		return gosnmp.DES, nil
	case "aes", "aes128":
		return gosnmp.AES, nil
	case "aes192":
		return gosnmp.AES192, nil
	case "aes256":
		return gosnmp.AES256, nil
	default:
		return gosnmp.NoPriv, fmt.Errorf("snmp: unsupported v3 priv protocol %q", s)
	}
}

// Walk connects to the infra node and walks rootOID, returning normalized SNMPVar entries.
func (w *GoSNMPWalker) Walk(ctx context.Context, node model.InfraNode, rootOID string) ([]SNMPVar, error) {
	g, err := w.buildClient(ctx, node)
	if err != nil {
		return nil, err
	}
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s: %w", node.ManagementIP, err)
	}
	defer func() {
		if g.Conn != nil {
			_ = g.Conn.Close()
		}
	}()

	pdus, err := g.BulkWalkAll(rootOID)
	if err != nil {
		// Some older Zyxel firmwares fail on GETBULK for specific enterprise tables; retry with GETNEXT.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pdus, err = g.WalkAll(rootOID)
		if err != nil {
			return nil, err
		}
	}

	out := make([]SNMPVar, 0, len(pdus))
	for _, pdu := range pdus {
		if pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance || pdu.Type == gosnmp.EndOfMibView {
			continue
		}
		out = append(out, SNMPVar{
			OID:   normalizeOID(pdu.Name),
			Type:  pdu.Type.String(),
			Value: pdu.Value,
		})
	}
	return out, nil
}

// PortInfo holds interface state and counters parsed from IF-MIB.
type PortInfo struct {
	IfIndex   int    `json:"if_index"`
	Name      string `json:"name"`
	Descr     string `json:"descr,omitempty"`
	Alias     string `json:"alias,omitempty"`
	MAC       string `json:"mac,omitempty"`
	OperUp    bool   `json:"oper_up"`
	SpeedMbps int    `json:"speed_mbps"`
	InOctets  uint64 `json:"in_octets"`
	OutOctets uint64 `json:"out_octets"`
	hasHCIn   bool
	hasHCOut  bool
	hasHighSp bool
}

// FDBEntry represents a learned MAC entry from BRIDGE-MIB or Q-BRIDGE-MIB.
type FDBEntry struct {
	MAC        string `json:"mac"`
	VLAN       int    `json:"vlan,omitempty"`
	BridgePort int    `json:"bridge_port"`
	IfIndex    int    `json:"if_index"`
	PortName   string `json:"port_name,omitempty"`
}

// SNMPLLDPNeighbor represents a remote LLDP neighbor read via LLDP-MIB.
type SNMPLLDPNeighbor struct {
	LocalPortNum     int    `json:"local_port_num"`
	LocalIfIndex     int    `json:"local_if_index"`
	LocalPortName    string `json:"local_port_name,omitempty"`
	RemoteChassisID  string `json:"remote_chassis_id"`
	RemoteChassisMAC string `json:"remote_chassis_mac,omitempty"`
	RemotePortID     string `json:"remote_port_id"`
	RemotePortDesc   string `json:"remote_port_desc,omitempty"`
	RemoteSysName    string `json:"remote_sys_name,omitempty"`
	RemoteSysDesc    string `json:"remote_sys_desc,omitempty"`
}

// WiFiClient represents an associated wireless station read from Zyxel Enterprise MIBs.
type WiFiClient struct {
	MAC  string `json:"mac"`
	SSID string `json:"ssid,omitempty"`
	Band string `json:"band,omitempty"`
	RSSI int    `json:"rssi,omitempty"`
}

// InfraPollResult is the aggregated SNMP snapshot of a single switch or AP.
type InfraPollResult struct {
	NodeID        string             `json:"node_id"`
	PolledAt      time.Time          `json:"polled_at"`
	Online        bool               `json:"online"`
	BridgeMAC     string             `json:"bridge_mac,omitempty"`
	Ports         map[int]*PortInfo  `json:"ports"`
	FDB           []FDBEntry         `json:"fdb"`
	LLDPNeighbors []SNMPLLDPNeighbor `json:"lldp_neighbors"`
	WiFiClients   []WiFiClient       `json:"wifi_clients"`
	Warnings      []string           `json:"warnings,omitempty"`
	Error         string             `json:"error,omitempty"`
}

// PollInfraNode queries IF-MIB, BRIDGE-MIB, Q-BRIDGE-MIB, LLDP-MIB, and Zyxel Wireless MIBs
// for a configured InfraNode. Subtrees unsupported by a device degrade gracefully.
func PollInfraNode(ctx context.Context, walker SNMPWalker, node model.InfraNode) (*InfraPollResult, error) {
	res := &InfraPollResult{
		NodeID:   node.ID,
		PolledAt: time.Now().UTC(),
		Ports:    make(map[int]*PortInfo),
	}
	if walker == nil {
		return nil, fmt.Errorf("snmp: nil walker")
	}

	// 1. IF-MIB (ifTable + ifXTable) — primary reachability check.
	ifVars, ifErr := walker.Walk(ctx, node, OIDIfTable)
	ifXVars, ifXErr := walker.Walk(ctx, node, OIDIfXTable)
	if ifErr != nil && ifXErr != nil {
		res.Online = false
		res.Error = fmt.Sprintf("IF-MIB walk failed: %v", ifErr)
		return res, ifErr
	}
	res.Online = true
	parseIFMIB(ifVars, ifXVars, res.Ports)

	// Optional bridge base MAC (for matching switch/AP against LLDP and device MACs).
	if bridgeVars, err := walker.Walk(ctx, node, OIDDot1dBridgeAddr); err == nil {
		for _, v := range bridgeVars {
			if mac := snmpValueToMAC(v.Value); mac != "" {
				res.BridgeMAC = mac
				break
			}
		}
	}
	if res.BridgeMAC == "" {
		// Fall back to lowest ifIndex with a non-empty port MAC (deterministic).
		idxs := make([]int, 0, len(res.Ports))
		for idx := range res.Ports {
			idxs = append(idxs, idx)
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			if p := res.Ports[idx]; p != nil && p.MAC != "" {
				res.BridgeMAC = p.MAC
				break
			}
		}
	}

	// 2. BRIDGE-MIB dot1dBasePortIfIndex (bridgePort -> ifIndex).
	basePortToIf := make(map[int]int)
	if bpVars, err := walker.Walk(ctx, node, OIDDot1dBasePortTable); err == nil {
		parseBasePortTable(bpVars, basePortToIf)
	}

	// 3. Q-BRIDGE-MIB (VLAN-aware FDB) + BRIDGE-MIB (legacy FDB).
	qVars, _ := walker.Walk(ctx, node, OIDDot1qTpFdbTable)
	bVars, _ := walker.Walk(ctx, node, OIDDot1dTpFdbTable)
	res.FDB = parseFDBTables(qVars, bVars, basePortToIf, res.Ports)

	// 4. LLDP-MIB (local port names + remote neighbors).
	locPortNames := make(map[int]string)
	if locVars, err := walker.Walk(ctx, node, OIDLLDPLocPortTable); err == nil {
		parseLLDPLocPortTable(locVars, locPortNames)
	}
	if remVars, err := walker.Walk(ctx, node, OIDLLDPRemTable); err == nil {
		res.LLDPNeighbors = parseLLDPRemTable(remVars, locPortNames, basePortToIf, res.Ports)
	}

	// 5. Zyxel AP Wireless Client MIBs (gracefully degrade if unsupported/empty).
	kind := strings.ToLower(strings.TrimSpace(node.Kind))
	if kind == "ap" || kind == "other" || kind == "" {
		if wVars, err := walker.Walk(ctx, node, OIDZyxelWLANStationTable); err == nil && len(wVars) > 0 {
			res.WiFiClients = append(res.WiFiClients, parseZyxelWLANTable(wVars, OIDZyxelWLANStationTable)...)
		}
		if len(res.WiFiClients) == 0 {
			if legacyVars, err := walker.Walk(ctx, node, OIDZyxelWLANLegacyTable); err == nil && len(legacyVars) > 0 {
				res.WiFiClients = append(res.WiFiClients, parseZyxelWLANTable(legacyVars, OIDZyxelWLANLegacyTable)...)
			}
		}
	}

	return res, nil
}

func parseIFMIB(ifVars, ifXVars []SNMPVar, ports map[int]*PortInfo) {
	getOrCreate := func(idx int) *PortInfo {
		p, ok := ports[idx]
		if !ok {
			p = &PortInfo{IfIndex: idx}
			ports[idx] = p
		}
		return p
	}

	for _, v := range ifVars {
		col, idx, ok := splitSingleIndex(v.OID, OIDIfTable)
		if !ok || idx <= 0 {
			continue
		}
		p := getOrCreate(idx)
		switch col {
		case 2: // ifDescr
			p.Descr = snmpValueToString(v.Value)
			if p.Name == "" {
				p.Name = p.Descr
			}
		case 5: // ifSpeed (bps)
			if !p.hasHighSp {
				if spd := snmpValueToUint64(v.Value); spd > 0 {
					p.SpeedMbps = int(spd / 1_000_000)
				}
			}
		case 6: // ifPhysAddress
			if mac := snmpValueToMAC(v.Value); mac != "" {
				p.MAC = mac
			}
		case 8: // ifOperStatus (1 = up)
			p.OperUp = snmpValueToInt64(v.Value) == 1
		case 10: // ifInOctets
			if !p.hasHCIn {
				p.InOctets = snmpValueToUint64(v.Value)
			}
		case 16: // ifOutOctets
			if !p.hasHCOut {
				p.OutOctets = snmpValueToUint64(v.Value)
			}
		}
	}

	for _, v := range ifXVars {
		col, idx, ok := splitSingleIndex(v.OID, OIDIfXTable)
		if !ok || idx <= 0 {
			continue
		}
		p := getOrCreate(idx)
		switch col {
		case 1: // ifName
			if name := snmpValueToString(v.Value); name != "" {
				p.Name = name
			}
		case 6: // ifHCInOctets
			p.InOctets = snmpValueToUint64(v.Value)
			p.hasHCIn = true
		case 10: // ifHCOutOctets
			p.OutOctets = snmpValueToUint64(v.Value)
			p.hasHCOut = true
		case 15: // ifHighSpeed (Mbps)
			if mbps := snmpValueToUint64(v.Value); mbps > 0 {
				p.SpeedMbps = int(mbps)
				p.hasHighSp = true
			}
		case 18: // ifAlias
			p.Alias = snmpValueToString(v.Value)
		}
	}

	for idx, p := range ports {
		if p.Name == "" {
			p.Name = fmt.Sprintf("port-%d", idx)
		}
	}
}

func parseBasePortTable(vars []SNMPVar, out map[int]int) {
	for _, v := range vars {
		col, bp, ok := splitSingleIndex(v.OID, OIDDot1dBasePortTable)
		if !ok || bp <= 0 {
			continue
		}
		if col == 2 { // dot1dBasePortIfIndex
			if ifIdx := int(snmpValueToInt64(v.Value)); ifIdx > 0 {
				out[bp] = ifIdx
			}
		}
	}
}

func parseFDBTables(qVars, bVars []SNMPVar, basePortToIf map[int]int, ports map[int]*PortInfo) []FDBEntry {
	type fdbKey struct {
		vlan int
		mac  string
	}
	type rawFDB struct {
		vlan       int
		mac        string
		bridgePort int
		status     int
	}
	entries := make(map[fdbKey]*rawFDB)

	// Q-BRIDGE-MIB: 1.3.6.1.2.1.17.7.1.2.2.1.<col>.<vlan>.<m1>.<m2>.<m3>.<m4>.<m5>.<m6>
	for _, v := range qVars {
		parts, ok := splitPrefixParts(v.OID, OIDDot1qTpFdbTable)
		if !ok || len(parts) < 8 {
			continue
		}
		col := parts[0]
		vlan := parts[1]
		mac, ok := partsToMAC(parts[2:8])
		if !ok {
			continue
		}
		k := fdbKey{vlan: vlan, mac: mac}
		rec, exists := entries[k]
		if !exists {
			rec = &rawFDB{vlan: vlan, mac: mac}
			entries[k] = rec
		}
		switch col {
		case 2: // dot1qTpFdbPort
			rec.bridgePort = int(snmpValueToInt64(v.Value))
		case 3: // dot1qTpFdbStatus (3=learned, 4=self, 5=mgmt)
			rec.status = int(snmpValueToInt64(v.Value))
		}
	}

	// BRIDGE-MIB: 1.3.6.1.2.1.17.4.3.1.<col>.<m1>.<m2>.<m3>.<m4>.<m5>.<m6>
	// Only add entries not already discovered via Q-BRIDGE-MIB.
	seenMAC := make(map[string]struct{}, len(entries))
	for k := range entries {
		seenMAC[k.mac] = struct{}{}
	}
	bEntries := make(map[string]*rawFDB)
	for _, v := range bVars {
		parts, ok := splitPrefixParts(v.OID, OIDDot1dTpFdbTable)
		if !ok || len(parts) < 7 {
			continue
		}
		col := parts[0]
		mac, ok := partsToMAC(parts[1:7])
		if !ok {
			continue
		}
		if _, already := seenMAC[mac]; already {
			continue
		}
		rec, exists := bEntries[mac]
		if !exists {
			rec = &rawFDB{mac: mac}
			bEntries[mac] = rec
		}
		switch col {
		case 2: // dot1dTpFdbPort
			rec.bridgePort = int(snmpValueToInt64(v.Value))
		case 3: // dot1dTpFdbStatus
			rec.status = int(snmpValueToInt64(v.Value))
		}
	}
	for mac, rec := range bEntries {
		entries[fdbKey{vlan: 0, mac: mac}] = rec
	}

	out := make([]FDBEntry, 0, len(entries))
	for _, rec := range entries {
		if rec.bridgePort <= 0 {
			continue
		}
		// Ignore status 2 (invalid) and 4 (self / switch CPU MAC).
		if rec.status == 2 || rec.status == 4 {
			continue
		}
		ifIdx := rec.bridgePort
		if mapped, ok := basePortToIf[rec.bridgePort]; ok {
			ifIdx = mapped
		}
		portName := ""
		if p, ok := ports[ifIdx]; ok {
			portName = p.Name
		}
		out = append(out, FDBEntry{
			MAC:        rec.mac,
			VLAN:       rec.vlan,
			BridgePort: rec.bridgePort,
			IfIndex:    ifIdx,
			PortName:   portName,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IfIndex != out[j].IfIndex {
			return out[i].IfIndex < out[j].IfIndex
		}
		if out[i].VLAN != out[j].VLAN {
			return out[i].VLAN < out[j].VLAN
		}
		return out[i].MAC < out[j].MAC
	})
	return out
}

func parseLLDPLocPortTable(vars []SNMPVar, out map[int]string) {
	for _, v := range vars {
		col, portNum, ok := splitSingleIndex(v.OID, OIDLLDPLocPortTable)
		if !ok || portNum <= 0 {
			continue
		}
		switch col {
		case 3: // lldpLocPortId
			if s := snmpValueToString(v.Value); s != "" {
				out[portNum] = s
			}
		case 4: // lldpLocPortDesc
			if _, exists := out[portNum]; !exists {
				if s := snmpValueToString(v.Value); s != "" {
					out[portNum] = s
				}
			}
		}
	}
}

func parseLLDPRemTable(vars []SNMPVar, locPortNames map[int]string, basePortToIf map[int]int, ports map[int]*PortInfo) []SNMPLLDPNeighbor {
	type remKey struct {
		timeMark  int
		localPort int
		remIdx    int
	}
	type rawRem struct {
		localPort       int
		chassisSubtype  int
		chassisVal      any
		portSubtype     int
		portVal         any
		portDesc        string
		sysName         string
		sysDesc         string
	}
	rows := make(map[remKey]*rawRem)

	// 1.0.8802.1.1.2.1.4.1.1.<col>.<timeMark>.<localPortNum>.<remIndex>
	for _, v := range vars {
		parts, ok := splitPrefixParts(v.OID, OIDLLDPRemTable)
		if !ok || len(parts) < 4 {
			continue
		}
		col := parts[0]
		k := remKey{timeMark: parts[1], localPort: parts[2], remIdx: parts[3]}
		rec, exists := rows[k]
		if !exists {
			rec = &rawRem{localPort: parts[2]}
			rows[k] = rec
		}
		switch col {
		case 4: // lldpRemChassisIdSubtype
			rec.chassisSubtype = int(snmpValueToInt64(v.Value))
		case 5: // lldpRemChassisId
			rec.chassisVal = v.Value
		case 6: // lldpRemPortIdSubtype
			rec.portSubtype = int(snmpValueToInt64(v.Value))
		case 7: // lldpRemPortId
			rec.portVal = v.Value
		case 8: // lldpRemPortDesc
			rec.portDesc = snmpValueToString(v.Value)
		case 9: // lldpRemSysName
			rec.sysName = snmpValueToString(v.Value)
		case 10: // lldpRemSysDesc
			rec.sysDesc = snmpValueToString(v.Value)
		}
	}

	out := make([]SNMPLLDPNeighbor, 0, len(rows))
	for _, rec := range rows {
		chassisID, chassisMAC := decodeSNMPChassisOrPort(rec.chassisSubtype, rec.chassisVal, true)
		portID, _ := decodeSNMPChassisOrPort(rec.portSubtype, rec.portVal, false)
		if chassisID == "" && rec.sysName == "" {
			continue
		}

		ifIdx := rec.localPort
		if mapped, ok := basePortToIf[rec.localPort]; ok {
			ifIdx = mapped
		}
		portName := locPortNames[rec.localPort]
		if p, ok := ports[ifIdx]; ok && p.Name != "" {
			portName = p.Name
		}
		if portName == "" {
			portName = fmt.Sprintf("port-%d", ifIdx)
		}

		out = append(out, SNMPLLDPNeighbor{
			LocalPortNum:     rec.localPort,
			LocalIfIndex:     ifIdx,
			LocalPortName:    portName,
			RemoteChassisID:  chassisID,
			RemoteChassisMAC: chassisMAC,
			RemotePortID:     portID,
			RemotePortDesc:   rec.portDesc,
			RemoteSysName:    rec.sysName,
			RemoteSysDesc:    rec.sysDesc,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LocalIfIndex != out[j].LocalIfIndex {
			return out[i].LocalIfIndex < out[j].LocalIfIndex
		}
		return out[i].RemoteChassisID < out[j].RemoteChassisID
	})
	return out
}

func decodeSNMPChassisOrPort(subtype int, val any, isChassis bool) (string, string) {
	if val == nil {
		return "", ""
	}
	macSubtype := 3
	if isChassis {
		macSubtype = 4
	}
	if subtype == macSubtype {
		if mac := snmpValueToMAC(val); mac != "" {
			return mac, mac
		}
	}
	if mac := snmpValueToMAC(val); mac != "" && (isChassis || subtype == macSubtype) {
		return mac, mac
	}
	if s := snmpValueToString(val); s != "" {
		return s, ""
	}
	if b, ok := val.([]byte); ok {
		return strings.ToLower(hex.EncodeToString(b)), ""
	}
	return fmt.Sprint(val), ""
}

// parseZyxelWLANTable decodes associated Wi-Fi stations from Zyxel Enterprise MIBs:
//   - ZYXEL-ES-WIRELESS-MIB (1.3.6.1.4.1.890.1.15.3.5.1[.1].<col>.<rowIdx...>)
//   - Legacy Zyxel Wireless (1.3.6.1.4.1.890.1.6.22[.1[.1[.1]]].<col>.<rowIdx...>)
//
// It tolerates firmware differences in entry nesting and column ordering.
func parseZyxelWLANTable(vars []SNMPVar, rootOID string) []WiFiClient {
	type colVal struct {
		col int
		val any
	}
	rows := make(map[string][]colVal)
	rowParts := make(map[string][]int)

	for _, v := range vars {
		parts, ok := splitPrefixParts(v.OID, rootOID)
		if !ok || len(parts) < 2 {
			continue
		}

		// Strip entry wrapper sub-identifiers (e.g. .1.<col>.<idx> or .1.1.1.<col>.<idx>).
		if rootOID == OIDZyxelWLANStationTable {
			// Standard: 1.3.6.1.4.1.890.1.15.3.5.1.1.<col>.<idx...>
			if len(parts) >= 3 && parts[0] == 1 {
				parts = parts[1:]
			}
		} else if rootOID == OIDZyxelWLANLegacyTable {
			// Common legacy table paths: ...6.22.1.1.1.<col>.<idx...> or ...6.22.1.1.<col>.<idx...>
			for len(parts) >= 3 && parts[0] == 1 {
				// Stop stripping once remaining length is 2 (col + idx) or next part isn't 1.
				if len(parts) == 3 && parts[1] > 1 {
					parts = parts[1:]
					break
				}
				if parts[1] == 1 && len(parts) >= 4 {
					parts = parts[1:]
					continue
				}
				parts = parts[1:]
				break
			}
		}

		if len(parts) < 2 {
			continue
		}
		col := parts[0]
		idxParts := parts[1:]
		idxKey := joinInts(idxParts)
		rows[idxKey] = append(rows[idxKey], colVal{col: col, val: v.Value})
		rowParts[idxKey] = idxParts
	}

	idxKeys := make([]string, 0, len(rows))
	for k := range rows {
		idxKeys = append(idxKeys, k)
	}
	sort.Strings(idxKeys)

	seen := make(map[string]struct{})
	out := make([]WiFiClient, 0, len(rows))

	for _, idxKey := range idxKeys {
		cols := rows[idxKey]
		sort.Slice(cols, func(i, j int) bool { return cols[i].col < cols[j].col })
		colMap := make(map[int]any, len(cols))
		for _, cv := range cols {
			colMap[cv.col] = cv.val
		}

		var cli WiFiClient
		macCol := 0

		// 1. Extract MAC: check columns 2, 1, then any column holding a valid MAC, then OID suffix.
		for _, c := range []int{2, 1} {
			if val, ok := colMap[c]; ok {
				if mac := snmpValueToMAC(val); mac != "" {
					cli.MAC = mac
					macCol = c
					break
				}
			}
		}
		if cli.MAC == "" {
			for _, cv := range cols {
				if mac := snmpValueToMAC(cv.val); mac != "" {
					cli.MAC = mac
					macCol = cv.col
					break
				}
			}
		}
		if cli.MAC == "" {
			// Check if row index ends with 6 MAC octets.
			ip := rowParts[idxKey]
			if len(ip) >= 6 {
				if mac, ok := partsToMAC(ip[len(ip)-6:]); ok {
					cli.MAC = mac
					macCol = 0
				}
			}
		}
		if cli.MAC == "" {
			continue
		}

		// 2. Extract SSID from expected column immediately following MAC column first
		// (so SSIDs like "HomeWiFi-5G" are never misclassified as a radio band).
		ssidCol := macCol + 1
		if val, ok := colMap[ssidCol]; ok {
			if s := snmpValueToString(val); s != "" && snmpValueToMAC(val) != cli.MAC {
				cli.SSID = s
			}
		}

		// 3. Extract RSSI, Band, and fallback SSID from remaining columns.
		for _, cv := range cols {
			if cv.col == macCol || (cli.SSID != "" && cv.col == ssidCol) {
				continue
			}
			if snmpValueToMAC(cv.val) == cli.MAC {
				continue
			}
			// Check numeric values first (RSSI or channel/radio).
			if num, isNum := snmpTryInt64(cv.val); isNum {
				if num < 0 && num >= -120 {
					cli.RSSI = int(num)
					continue
				}
				if cv.col == macCol+2 && num > 0 && num <= 100 && cli.RSSI == 0 {
					cli.RSSI = -int(num)
					continue
				}
				if cv.col >= macCol+3 && cli.Band == "" {
					if b := inferBandFromNumber(int(num)); b != "" {
						cli.Band = b
					}
				}
				continue
			}

			// String values: distinguish strict Band token vs SSID.
			if s := snmpValueToString(cv.val); s != "" {
				if b := normalizeWiFiBand(s); b != "" {
					cli.Band = b
				} else if cli.SSID == "" && cv.col > macCol {
					cli.SSID = s
				}
			}
		}

		if _, dup := seen[cli.MAC]; dup {
			continue
		}
		seen[cli.MAC] = struct{}{}
		out = append(out, cli)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MAC < out[j].MAC })
	return out
}

func normalizeWiFiBand(s string) string {
	low := strings.ToLower(strings.TrimSpace(s))
	switch low {
	case "6g", "6ghz", "6 ghz", "6.0ghz", "802.11be", "11be", "radio3":
		return "6GHz"
	case "5g", "5ghz", "5 ghz", "5.0ghz", "802.11a", "802.11ac", "802.11an", "802.11a/n", "802.11a/n/ac", "802.11a/n/ac/ax", "11a", "11ac", "11an", "11ax-5g", "5g-ax", "radio2":
		return "5GHz"
	case "2.4g", "2.4ghz", "2.4 ghz", "2g", "2ghz", "2 ghz", "802.11b", "802.11g", "802.11bg", "802.11bgn", "802.11b/g/n", "802.11b/g/n/ax", "11b", "11g", "11bg", "11bgn", "11ax-2g", "2.4g-ax", "radio1":
		return "2.4GHz"
	}
	if strings.HasPrefix(low, "802.11") {
		if strings.Contains(low, "6g") {
			return "6GHz"
		}
		if strings.Contains(low, "5g") {
			return "5GHz"
		}
		if strings.Contains(low, "2.4") || strings.Contains(low, "2g") {
			return "2.4GHz"
		}
	}
	return ""
}

func inferBandFromNumber(v int) string {
	switch {
	case v == 1:
		return "2.4GHz"
	case v == 2:
		return "5GHz"
	case v == 3:
		return "6GHz"
	case v >= 1 && v <= 14:
		return "2.4GHz"
	case v >= 36 && v <= 177:
		return "5GHz"
	default:
		return ""
	}
}

// --- OID & Value helpers ---

func normalizeOID(oid string) string {
	return strings.TrimPrefix(strings.TrimSpace(oid), ".")
}

func splitPrefixParts(oid, prefix string) ([]int, bool) {
	oid = normalizeOID(oid)
	prefix = normalizeOID(prefix)
	if !strings.HasPrefix(oid, prefix+".") {
		return nil, false
	}
	rest := oid[len(prefix)+1:]
	if rest == "" {
		return nil, false
	}
	tokens := strings.Split(rest, ".")
	parts := make([]int, 0, len(tokens))
	for _, t := range tokens {
		n, err := strconv.Atoi(t)
		if err != nil {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, true
}

func splitSingleIndex(oid, prefix string) (col, idx int, ok bool) {
	parts, ok := splitPrefixParts(oid, prefix)
	if !ok || len(parts) != 2 {
		return 0, 0, false
	}
	return parts[0], parts[1], true
}

func partsToMAC(parts []int) (string, bool) {
	if len(parts) != 6 {
		return "", false
	}
	b := make([]byte, 6)
	for i, p := range parts {
		if p < 0 || p > 255 {
			return "", false
		}
		b[i] = byte(p)
	}
	return strings.ToLower(net.HardwareAddr(b).String()), true
}

func joinInts(parts []int) string {
	s := make([]string, len(parts))
	for i, p := range parts {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ".")
}

func snmpValueToString(v any) string {
	switch val := v.(type) {
	case string:
		return cleanPrintable([]byte(val))
	case []byte:
		return cleanPrintable(val)
	default:
		return ""
	}
}

func snmpValueToMAC(v any) string {
	switch val := v.(type) {
	case []byte:
		if len(val) == 6 {
			// Reject all-zero MACs.
			allZero := true
			for _, b := range val {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return ""
			}
			return strings.ToLower(net.HardwareAddr(val).String())
		}
		if hw, err := net.ParseMAC(strings.TrimSpace(string(val))); err == nil && len(hw) == 6 {
			return strings.ToLower(hw.String())
		}
	case string:
		if len(val) == 6 {
			// Only treat raw 6-byte string as MAC if it contains non-printable bytes.
			nonPrint := false
			for i := 0; i < 6; i++ {
				if val[i] < 0x20 || val[i] > 0x7e {
					nonPrint = true
					break
				}
			}
			if nonPrint {
				return strings.ToLower(net.HardwareAddr([]byte(val)).String())
			}
		}
		if hw, err := net.ParseMAC(strings.TrimSpace(val)); err == nil && len(hw) == 6 {
			return strings.ToLower(hw.String())
		}
	}
	return ""
}

func snmpTryInt64(v any) (int64, bool) {
	switch val := v.(type) {
	case int:
		return int64(val), true
	case int8:
		return int64(val), true
	case int16:
		return int64(val), true
	case int32:
		return int64(val), true
	case int64:
		return val, true
	case uint:
		return int64(val), true
	case uint8:
		return int64(val), true
	case uint16:
		return int64(val), true
	case uint32:
		return int64(val), true
	case uint64:
		return int64(val), true
	default:
		return 0, false
	}
}

func snmpValueToInt64(v any) int64 {
	if n, ok := snmpTryInt64(v); ok {
		return n
	}
	return gosnmp.ToBigInt(v).Int64()
}

func snmpValueToUint64(v any) uint64 {
	switch val := v.(type) {
	case uint64:
		return val
	case uint32:
		return uint64(val)
	case uint:
		return uint64(val)
	case int:
		if val > 0 {
			return uint64(val)
		}
		return 0
	case int64:
		if val > 0 {
			return uint64(val)
		}
		return 0
	default:
		bi := gosnmp.ToBigInt(v)
		if bi.Sign() < 0 {
			return 0
		}
		return bi.Uint64()
	}
}
