package reconcile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/model"
)

type idPayload struct {
	ID string `json:"id"`
}

type namePayload struct {
	Name string `json:"name"`
}

type rulePayload struct {
	Rule string `json:"rule"`
}

type deviceIDPayload struct {
	DeviceID string `json:"device_id"`
}

// IsValidProposalKind reports whether kind is one of the 14 canonical proposal kinds.
func IsValidProposalKind(kind string) bool {
	switch kind {
	case model.ProposalUpsertDevice,
		model.ProposalDeleteDevice,
		model.ProposalUpsertDNSRecord,
		model.ProposalDeleteDNSRecord,
		model.ProposalAddUserRule,
		model.ProposalRemoveUserRule,
		model.ProposalUpsertGroup,
		model.ProposalDeleteGroup,
		model.ProposalUpsertNetwork,
		model.ProposalDeleteNetwork,
		model.ProposalUpsertInfraNode,
		model.ProposalDeleteInfraNode,
		model.ProposalUpsertDeviceLink,
		model.ProposalDeleteDeviceLink:
		return true
	default:
		return false
	}
}

// ValidateProposalInput validates a proposal's kind, confidence, and payload structure,
// and computes its canonical TargetKey.
func ValidateProposalInput(p *model.Proposal) error {
	if p == nil {
		return errors.New("proposal is nil")
	}
	p.Kind = strings.TrimSpace(p.Kind)
	if !IsValidProposalKind(p.Kind) {
		return fmt.Errorf("unsupported proposal kind %q", p.Kind)
	}
	if math.IsNaN(p.Confidence) || math.IsInf(p.Confidence, 0) || p.Confidence < 0 || p.Confidence > 1 {
		return fmt.Errorf("confidence must be between 0 and 1, got %v", p.Confidence)
	}

	raw := bytes.TrimSpace(p.Payload)
	if len(raw) == 0 {
		return errors.New("payload is required")
	}
	if raw[0] != '{' || !json.Valid(raw) {
		return errors.New("payload must be a valid JSON object")
	}

	switch p.Kind {
	case model.ProposalUpsertDevice:
		var dev model.Device
		if err := json.Unmarshal(raw, &dev); err != nil {
			return fmt.Errorf("invalid upsert_device payload: %w", err)
		}
		if id := strings.TrimSpace(dev.ID); id != "" {
			p.TargetKey = "device:" + id
		} else if host := strings.ToLower(strings.TrimSpace(dev.Hostname)); host != "" {
			p.TargetKey = "device:" + host
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteDevice:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_device payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_device payload requires id")
		}
		p.TargetKey = "device:" + id

	case model.ProposalUpsertDNSRecord:
		var rec model.DNSRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("invalid upsert_dns_record payload: %w", err)
		}
		domain := normDomain(rec.Domain)
		typ := strings.ToUpper(strings.TrimSpace(rec.Type))
		if domain != "" || typ != "" {
			p.TargetKey = "dns_record:" + domain + "/" + typ
		} else if id := strings.TrimSpace(rec.ID); id != "" {
			p.TargetKey = "dns_record:" + id
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteDNSRecord:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_dns_record payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_dns_record payload requires id")
		}
		p.TargetKey = "dns_record:" + id

	case model.ProposalAddUserRule, model.ProposalRemoveUserRule:
		var pl rulePayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid %s payload: %w", p.Kind, err)
		}
		rule := strings.TrimSpace(pl.Rule)
		if rule == "" {
			return fmt.Errorf("%s payload requires rule", p.Kind)
		}
		p.TargetKey = "user_rule:" + rule

	case model.ProposalUpsertGroup:
		var grp model.DeviceGroup
		if err := json.Unmarshal(raw, &grp); err != nil {
			return fmt.Errorf("invalid upsert_group payload: %w", err)
		}
		if name := strings.ToLower(strings.TrimSpace(grp.Name)); name != "" {
			p.TargetKey = "group:" + name
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteGroup:
		var pl namePayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_group payload: %w", err)
		}
		name := strings.ToLower(strings.TrimSpace(pl.Name))
		if name == "" {
			return errors.New("delete_group payload requires name")
		}
		p.TargetKey = "group:" + name

	case model.ProposalUpsertNetwork:
		var n model.Network
		if err := json.Unmarshal(raw, &n); err != nil {
			return fmt.Errorf("invalid upsert_network payload: %w", err)
		}
		if id := strings.TrimSpace(n.ID); id != "" {
			p.TargetKey = "network:" + id
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteNetwork:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_network payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_network payload requires id")
		}
		p.TargetKey = "network:" + id

	case model.ProposalUpsertInfraNode:
		var node model.InfraNode
		if err := json.Unmarshal(raw, &node); err != nil {
			return fmt.Errorf("invalid upsert_infra_node payload: %w", err)
		}
		if id := strings.TrimSpace(node.ID); id != "" {
			p.TargetKey = "infra_node:" + id
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteInfraNode:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_infra_node payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_infra_node payload requires id")
		}
		p.TargetKey = "infra_node:" + id

	case model.ProposalUpsertDeviceLink:
		var link model.ManualDeviceLink
		if err := json.Unmarshal(raw, &link); err != nil {
			return fmt.Errorf("invalid upsert_device_link payload: %w", err)
		}
		if devID := strings.TrimSpace(link.DeviceID); devID != "" {
			p.TargetKey = "device_link:" + devID
		} else {
			p.TargetKey = ""
		}

	case model.ProposalDeleteDeviceLink:
		var pl deviceIDPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("invalid delete_device_link payload: %w", err)
		}
		devID := strings.TrimSpace(pl.DeviceID)
		if devID == "" {
			return errors.New("delete_device_link payload requires device_id")
		}
		p.TargetKey = "device_link:" + devID
	}

	return nil
}

// ExtractConflictKeys returns all canonical resource keys touched by p so concurrent
// active proposals touching the same device, hostname, MAC, IP, DNS record, rule, group,
// network, infra node, or device link can be accurately flagged as conflicting.
func ExtractConflictKeys(p model.Proposal) []string {
	seen := make(map[string]struct{})
	add := func(k string) {
		if k != "" {
			seen[k] = struct{}{}
		}
	}

	raw := bytes.TrimSpace(p.Payload)
	switch p.Kind {
	case model.ProposalUpsertDevice:
		var dev model.Device
		if json.Unmarshal(raw, &dev) == nil {
			if id := strings.TrimSpace(dev.ID); id != "" {
				add("device:" + id)
			}
			if host := strings.ToLower(strings.TrimSpace(dev.Hostname)); host != "" {
				add("hostname:" + host)
			}
			for _, alias := range dev.Aliases {
				if a := strings.ToLower(strings.TrimSpace(alias)); a != "" {
					add("hostname:" + a)
				}
			}
			for _, rawMAC := range dev.MACs {
				if m := normMAC(rawMAC); m != "" {
					add("mac:" + m)
				}
			}
			for _, r := range dev.Reservations {
				if ip := normIPv4(r.IPv4); ip != "" {
					add("ipv4:" + ip)
				}
				if iid := normIPv6IIDKey(r.NetworkID, r.IPv6InterfaceID); iid != "" {
					add("ipv6:" + iid)
				}
			}
		}

	case model.ProposalDeleteDevice:
		var pl idPayload
		if json.Unmarshal(raw, &pl) == nil {
			if id := strings.TrimSpace(pl.ID); id != "" {
				add("device:" + id)
				add("device_link:" + id)
			}
		}

	case model.ProposalUpsertDNSRecord:
		var rec model.DNSRecord
		if json.Unmarshal(raw, &rec) == nil {
			if id := strings.TrimSpace(rec.ID); id != "" {
				add("dns_record:" + id)
			}
			domain := normDomain(rec.Domain)
			typ := strings.ToUpper(strings.TrimSpace(rec.Type))
			if domain != "" && typ != "" {
				add("dns_record:" + domain + "/" + typ)
			}
		}

	case model.ProposalDeleteDNSRecord:
		var pl idPayload
		if json.Unmarshal(raw, &pl) == nil {
			if id := strings.TrimSpace(pl.ID); id != "" {
				add("dns_record:" + id)
			}
		}

	case model.ProposalAddUserRule, model.ProposalRemoveUserRule:
		var pl rulePayload
		if json.Unmarshal(raw, &pl) == nil {
			if rule := strings.TrimSpace(pl.Rule); rule != "" {
				add("user_rule:" + rule)
			}
		}

	case model.ProposalUpsertGroup:
		var grp model.DeviceGroup
		if json.Unmarshal(raw, &grp) == nil {
			if name := strings.ToLower(strings.TrimSpace(grp.Name)); name != "" {
				add("group:" + name)
			}
		}

	case model.ProposalDeleteGroup:
		var pl namePayload
		if json.Unmarshal(raw, &pl) == nil {
			if name := strings.ToLower(strings.TrimSpace(pl.Name)); name != "" {
				add("group:" + name)
			}
		}

	case model.ProposalUpsertNetwork:
		var n model.Network
		if json.Unmarshal(raw, &n) == nil {
			if id := strings.TrimSpace(n.ID); id != "" {
				add("network:" + id)
			}
			if iface := strings.TrimSpace(n.Interface); iface != "" {
				add("interface:" + iface)
			}
		}

	case model.ProposalDeleteNetwork:
		var pl idPayload
		if json.Unmarshal(raw, &pl) == nil {
			if id := strings.TrimSpace(pl.ID); id != "" {
				add("network:" + id)
			}
		}

	case model.ProposalUpsertInfraNode:
		var node model.InfraNode
		if json.Unmarshal(raw, &node) == nil {
			if id := strings.TrimSpace(node.ID); id != "" {
				add("infra_node:" + id)
			}
		}

	case model.ProposalDeleteInfraNode:
		var pl idPayload
		if json.Unmarshal(raw, &pl) == nil {
			if id := strings.TrimSpace(pl.ID); id != "" {
				add("infra_node:" + id)
			}
		}

	case model.ProposalUpsertDeviceLink:
		var link model.ManualDeviceLink
		if json.Unmarshal(raw, &link) == nil {
			if devID := strings.TrimSpace(link.DeviceID); devID != "" {
				add("device_link:" + devID)
			}
		}

	case model.ProposalDeleteDeviceLink:
		var pl deviceIDPayload
		if json.Unmarshal(raw, &pl) == nil {
			if devID := strings.TrimSpace(pl.DeviceID); devID != "" {
				add("device_link:" + devID)
			}
		}
	}

	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ApplyProposalToState mutates a cloned DesiredState according to the proposal's kind and payload.
func ApplyProposalToState(st *model.DesiredState, p model.Proposal) error {
	if st == nil {
		return errors.New("state is nil")
	}
	st.NormalizeSlices()

	raw := bytes.TrimSpace(p.Payload)
	if len(raw) == 0 || raw[0] != '{' {
		return errors.New("proposal payload must be a JSON object")
	}

	switch p.Kind {
	case model.ProposalUpsertDevice:
		var dev model.Device
		if err := json.Unmarshal(raw, &dev); err != nil {
			return fmt.Errorf("decode upsert_device payload: %w", err)
		}
		dev.ID = strings.TrimSpace(dev.ID)
		if dev.ID == "" {
			normHost := strings.ToLower(strings.TrimSpace(dev.Hostname))
			if normHost != "" {
				for i := range st.Devices {
					if strings.EqualFold(st.Devices[i].Hostname, normHost) && sharesAnyMAC(st.Devices[i].MACs, dev.MACs) {
						dev.ID = st.Devices[i].ID
						st.Devices[i] = dev
						return nil
					}
				}
			}
			dev.ID = uuid.NewString()
		}
		for i := range st.Devices {
			if st.Devices[i].ID == dev.ID {
				st.Devices[i] = dev
				return nil
			}
		}
		st.Devices = append(st.Devices, dev)
		return nil

	case model.ProposalDeleteDevice:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_device payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_device payload requires id")
		}
		for i, d := range st.Devices {
			if d.ID == id {
				st.Devices = append(st.Devices[:i], st.Devices[i+1:]...)
				break
			}
		}
		filtered := st.Topology.DeviceLinks[:0]
		for _, l := range st.Topology.DeviceLinks {
			if l.DeviceID != id {
				filtered = append(filtered, l)
			}
		}
		st.Topology.DeviceLinks = filtered
		return nil

	case model.ProposalUpsertDNSRecord:
		var rec model.DNSRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("decode upsert_dns_record payload: %w", err)
		}
		rec.ID = strings.TrimSpace(rec.ID)
		rec.Domain = normDomain(rec.Domain)
		rec.Type = strings.ToUpper(strings.TrimSpace(rec.Type))
		if rec.ID != "" {
			for i := range st.DNS.CustomRecords {
				if st.DNS.CustomRecords[i].ID == rec.ID {
					st.DNS.CustomRecords[i] = rec
					return nil
				}
			}
			st.DNS.CustomRecords = append(st.DNS.CustomRecords, rec)
			return nil
		}
		if rec.Domain != "" && rec.Type != "" {
			for i := range st.DNS.CustomRecords {
				if normDomain(st.DNS.CustomRecords[i].Domain) == rec.Domain &&
					strings.EqualFold(strings.TrimSpace(st.DNS.CustomRecords[i].Type), rec.Type) {
					rec.ID = st.DNS.CustomRecords[i].ID
					st.DNS.CustomRecords[i] = rec
					return nil
				}
			}
		}
		rec.ID = uuid.NewString()
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, rec)
		return nil

	case model.ProposalDeleteDNSRecord:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_dns_record payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_dns_record payload requires id")
		}
		for i, r := range st.DNS.CustomRecords {
			if r.ID == id {
				st.DNS.CustomRecords = append(st.DNS.CustomRecords[:i], st.DNS.CustomRecords[i+1:]...)
				break
			}
		}
		return nil

	case model.ProposalAddUserRule:
		var pl rulePayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode add_user_rule payload: %w", err)
		}
		rule := strings.TrimSpace(pl.Rule)
		if rule == "" {
			return errors.New("add_user_rule payload requires rule")
		}
		for _, existing := range st.DNS.UserRules {
			if strings.TrimSpace(existing) == rule {
				return nil
			}
		}
		st.DNS.UserRules = append(st.DNS.UserRules, rule)
		return nil

	case model.ProposalRemoveUserRule:
		var pl rulePayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode remove_user_rule payload: %w", err)
		}
		rule := strings.TrimSpace(pl.Rule)
		if rule == "" {
			return errors.New("remove_user_rule payload requires rule")
		}
		filtered := st.DNS.UserRules[:0]
		for _, existing := range st.DNS.UserRules {
			if strings.TrimSpace(existing) != rule {
				filtered = append(filtered, existing)
			}
		}
		st.DNS.UserRules = filtered
		return nil

	case model.ProposalUpsertGroup:
		var grp model.DeviceGroup
		if err := json.Unmarshal(raw, &grp); err != nil {
			return fmt.Errorf("decode upsert_group payload: %w", err)
		}
		grp.Name = strings.ToLower(strings.TrimSpace(grp.Name))
		for i := range st.Groups {
			if strings.ToLower(strings.TrimSpace(st.Groups[i].Name)) == grp.Name {
				st.Groups[i] = grp
				return nil
			}
		}
		st.Groups = append(st.Groups, grp)
		return nil

	case model.ProposalDeleteGroup:
		var pl namePayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_group payload: %w", err)
		}
		name := strings.ToLower(strings.TrimSpace(pl.Name))
		if name == "" {
			return errors.New("delete_group payload requires name")
		}
		for i, g := range st.Groups {
			if strings.ToLower(strings.TrimSpace(g.Name)) == name {
				st.Groups = append(st.Groups[:i], st.Groups[i+1:]...)
				break
			}
		}
		return nil

	case model.ProposalUpsertNetwork:
		var n model.Network
		if err := json.Unmarshal(raw, &n); err != nil {
			return fmt.Errorf("decode upsert_network payload: %w", err)
		}
		n.ID = strings.TrimSpace(n.ID)
		if n.ID == "" {
			n.ID = uuid.NewString()
		}
		for i := range st.Networks {
			if st.Networks[i].ID == n.ID {
				st.Networks[i] = n
				return nil
			}
		}
		st.Networks = append(st.Networks, n)
		return nil

	case model.ProposalDeleteNetwork:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_network payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_network payload requires id")
		}
		for i, n := range st.Networks {
			if n.ID == id {
				st.Networks = append(st.Networks[:i], st.Networks[i+1:]...)
				break
			}
		}
		return nil

	case model.ProposalUpsertInfraNode:
		var node model.InfraNode
		if err := json.Unmarshal(raw, &node); err != nil {
			return fmt.Errorf("decode upsert_infra_node payload: %w", err)
		}
		node.ID = strings.TrimSpace(node.ID)
		if node.ID == "" {
			node.ID = uuid.NewString()
		}
		for i := range st.Topology.InfraNodes {
			if st.Topology.InfraNodes[i].ID == node.ID {
				st.Topology.InfraNodes[i] = node
				return nil
			}
		}
		st.Topology.InfraNodes = append(st.Topology.InfraNodes, node)
		return nil

	case model.ProposalDeleteInfraNode:
		var pl idPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_infra_node payload: %w", err)
		}
		id := strings.TrimSpace(pl.ID)
		if id == "" {
			return errors.New("delete_infra_node payload requires id")
		}
		for i, n := range st.Topology.InfraNodes {
			if n.ID == id {
				st.Topology.InfraNodes = append(st.Topology.InfraNodes[:i], st.Topology.InfraNodes[i+1:]...)
				break
			}
		}
		return nil

	case model.ProposalUpsertDeviceLink:
		var link model.ManualDeviceLink
		if err := json.Unmarshal(raw, &link); err != nil {
			return fmt.Errorf("decode upsert_device_link payload: %w", err)
		}
		link.DeviceID = strings.TrimSpace(link.DeviceID)
		link.InfraNodeID = strings.TrimSpace(link.InfraNodeID)
		for i := range st.Topology.DeviceLinks {
			if st.Topology.DeviceLinks[i].DeviceID == link.DeviceID {
				st.Topology.DeviceLinks[i] = link
				return nil
			}
		}
		st.Topology.DeviceLinks = append(st.Topology.DeviceLinks, link)
		return nil

	case model.ProposalDeleteDeviceLink:
		var pl deviceIDPayload
		if err := json.Unmarshal(raw, &pl); err != nil {
			return fmt.Errorf("decode delete_device_link payload: %w", err)
		}
		devID := strings.TrimSpace(pl.DeviceID)
		if devID == "" {
			return errors.New("delete_device_link payload requires device_id")
		}
		filtered := st.Topology.DeviceLinks[:0]
		for _, l := range st.Topology.DeviceLinks {
			if l.DeviceID != devID {
				filtered = append(filtered, l)
			}
		}
		st.Topology.DeviceLinks = filtered
		return nil

	default:
		return fmt.Errorf("unsupported proposal kind %q", p.Kind)
	}
}

func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

func normMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if hw, err := net.ParseMAC(s); err == nil {
		return strings.ToLower(hw.String())
	}
	return strings.ToLower(s)
}

func normIPv4(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
		return ip.String()
	}
	return s
}

func normIPv6IIDKey(networkID, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	netID := strings.TrimSpace(networkID)
	if addr, err := netip.ParseAddr(s); err == nil && addr.Is6() {
		b := addr.As16()
		var iid uint64
		for i := 8; i < 16; i++ {
			iid = (iid << 8) | uint64(b[i])
		}
		return fmt.Sprintf("%s/%x", netID, iid)
	}
	return netID + "/" + strings.ToLower(s)
}

func sharesAnyMAC(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, m := range a {
		if nm := normMAC(m); nm != "" {
			set[nm] = struct{}{}
		}
	}
	for _, m := range b {
		if nm := normMAC(m); nm != "" {
			if _, ok := set[nm]; ok {
				return true
			}
		}
	}
	return false
}
