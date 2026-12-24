package registry

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/elee1766/shepherd/pkg/model"
)

// ChangeEntry represents a single declarative diff item.
type ChangeEntry struct {
	Kind   string `json:"kind"`   // network, group, device, dns_record, blocklist, infra_node, section
	Action string `json:"action"` // add, update, remove
	ID     string `json:"id"`
	Detail string `json:"detail,omitempty"`
}

// StateDiff summarizes changes between two DesiredState snapshots.
type StateDiff struct {
	Changed bool          `json:"changed"`
	Summary string        `json:"summary"`
	Changes []ChangeEntry `json:"changes"`
}

// Diff computes a structured diff between current and target states.
func Diff(cur, target *model.DesiredState) StateDiff {
	c := cur.Clone()
	t := target.Clone()
	var changes []ChangeEntry

	if !jsonEqual(c.System, t.System) {
		changes = append(changes, ChangeEntry{Kind: "section", Action: "update", ID: "system", Detail: "system settings changed"})
	}
	if !jsonEqual(c.Alerts, t.Alerts) {
		changes = append(changes, ChangeEntry{Kind: "section", Action: "update", ID: "alerts", Detail: "alert settings changed"})
	}
	if !jsonEqual(c.Reconcile, t.Reconcile) {
		changes = append(changes, ChangeEntry{Kind: "section", Action: "update", ID: "reconcile", Detail: "reconciliation policy changed"})
	}

	diffByKey(&changes, "network", c.Networks, t.Networks, func(n model.Network) string { return n.ID })
	diffByKey(&changes, "group", c.Groups, t.Groups, func(g model.DeviceGroup) string { return g.Name })
	diffByKey(&changes, "device", c.Devices, t.Devices, func(d model.Device) string { return d.Hostname })
	diffByKey(&changes, "dns_record", c.DNS.CustomRecords, t.DNS.CustomRecords, func(r model.DNSRecord) string {
		if id := strings.TrimSpace(r.ID); id != "" {
			return id
		}
		return r.Domain + "/" + r.Type + "/" + r.Value
	})
	diffByKey(&changes, "blocklist", c.DNS.Blocklists, t.DNS.Blocklists, func(b model.Blocklist) string {
		if id := strings.TrimSpace(b.ID); id != "" {
			return id
		}
		return b.URL + "/" + b.Name
	})
	diffByKey(&changes, "infra_node", c.Topology.InfraNodes, t.Topology.InfraNodes, func(n model.InfraNode) string { return n.ID })

	// Compare remaining DNS fields excluding records & blocklists
	cDNS, tDNS := c.DNS, t.DNS
	cDNS.CustomRecords, tDNS.CustomRecords = nil, nil
	cDNS.Blocklists, tDNS.Blocklists = nil, nil
	if !jsonEqual(cDNS, tDNS) {
		changes = append(changes, ChangeEntry{Kind: "section", Action: "update", ID: "dns", Detail: "DNS resolver/blocking settings changed"})
	}

	// Compare remaining Topology fields
	cTopo, tTopo := c.Topology, t.Topology
	cTopo.InfraNodes, tTopo.InfraNodes = nil, nil
	if !jsonEqual(cTopo, tTopo) {
		changes = append(changes, ChangeEntry{Kind: "section", Action: "update", ID: "topology", Detail: "topology settings/links changed"})
	}

	if len(changes) == 0 {
		return StateDiff{Changed: false, Summary: "no changes", Changes: []ChangeEntry{}}
	}

	var adds, updates, removes int
	for _, ch := range changes {
		switch ch.Action {
		case "add":
			adds++
		case "update":
			updates++
		case "remove":
			removes++
		}
	}
	var parts []string
	if adds > 0 {
		parts = append(parts, fmt.Sprintf("+%d added", adds))
	}
	if updates > 0 {
		parts = append(parts, fmt.Sprintf("~%d updated", updates))
	}
	if removes > 0 {
		parts = append(parts, fmt.Sprintf("-%d removed", removes))
	}
	return StateDiff{
		Changed: true,
		Summary: strings.Join(parts, ", "),
		Changes: changes,
	}
}

func diffByKey[T any](out *[]ChangeEntry, kind string, cur, target []T, keyFn func(T) string) {
	curMap := make(map[string]T, len(cur))
	for _, item := range cur {
		curMap[keyFn(item)] = item
	}
	tgtMap := make(map[string]T, len(target))
	for _, item := range target {
		k := keyFn(item)
		tgtMap[k] = item
		old, exists := curMap[k]
		if !exists {
			*out = append(*out, ChangeEntry{Kind: kind, Action: "add", ID: k})
		} else if !jsonEqual(old, item) {
			*out = append(*out, ChangeEntry{Kind: kind, Action: "update", ID: k})
		}
	}
	for _, item := range cur {
		k := keyFn(item)
		if _, exists := tgtMap[k]; !exists {
			*out = append(*out, ChangeEntry{Kind: kind, Action: "remove", ID: k})
		}
	}
}

func jsonEqual(a, b any) bool {
	ba, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ba) == string(bb)
}
