package topology

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

// GraphNode Kind constants.
const (
	NodeKindInternet = "internet"
	NodeKindRouter   = "router"
	NodeKindNetwork  = "network"
	NodeKindSwitch   = "switch"
	NodeKindAP       = "ap"
	NodeKindDevice   = "device"
	NodeKindUnknown  = "unknown"
)

// GraphEdge Kind constants.
const (
	EdgeKindWAN       = "wan"
	EdgeKindInterface = "interface"
	EdgeKindUplink    = "uplink"
	EdgeKindWired     = "wired"
	EdgeKindWiFi      = "wifi"
	EdgeKindManual    = "manual"
)

// GraphEdge SourceType constants.
const (
	SourceLLDP     = "lldp"
	SourceSNMP     = "snmp"
	SourceManual   = "manual"
	SourceInferred = "inferred"
)

// Graph represents a UniFi-style live network topology graph.
type Graph struct {
	GeneratedAt time.Time   `json:"generated_at"`
	Nodes       []GraphNode `json:"nodes"`
	Edges       []GraphEdge `json:"edges"`
	Warnings    []string    `json:"warnings"`
}

// GraphNode represents a node in the topology graph (internet, router, network, switch, AP, client).
type GraphNode struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Vendor    string         `json:"vendor,omitempty"`
	IP        string         `json:"ip,omitempty"`
	MAC       string         `json:"mac,omitempty"`
	Online    bool           `json:"online"`
	Groups    []string       `json:"groups,omitempty"`
	RxBps     float64        `json:"rx_bps"`
	TxBps     float64        `json:"tx_bps"`
	PortCount int            `json:"port_count,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// GraphEdge represents a directed parent->child link in the topology graph.
type GraphEdge struct {
	ID         string  `json:"id"`
	Source     string  `json:"source"`
	Target     string  `json:"target"`
	Kind       string  `json:"kind"`
	Port       string  `json:"port,omitempty"`
	RemotePort string  `json:"remote_port,omitempty"`
	SpeedMbps  int     `json:"speed_mbps,omitempty"`
	SSID       string  `json:"ssid,omitempty"`
	Band       string  `json:"band,omitempty"`
	RSSI       int     `json:"rssi,omitempty"`
	RxBps      float64 `json:"rx_bps"`
	TxBps      float64 `json:"tx_bps"`
	SourceType string  `json:"source_type"`
}

// NewEmptyGraph returns an initialized empty Graph with non-nil slices.
func NewEmptyGraph(now time.Time) *Graph {
	return &Graph{
		GeneratedAt: now.UTC(),
		Nodes:       []GraphNode{},
		Edges:       []GraphEdge{},
		Warnings:    []string{},
	}
}

// Normalize sorts nodes, edges, and warnings deterministically and ensures non-nil slices.
func (g *Graph) Normalize() {
	if g == nil {
		return
	}
	if g.Nodes == nil {
		g.Nodes = []GraphNode{}
	}
	if g.Edges == nil {
		g.Edges = []GraphEdge{}
	}
	if g.Warnings == nil {
		g.Warnings = []string{}
	}
	for i := range g.Nodes {
		if len(g.Nodes[i].Groups) > 1 {
			sort.Strings(g.Nodes[i].Groups)
		}
	}
	sort.Slice(g.Nodes, func(i, j int) bool {
		return g.Nodes[i].ID < g.Nodes[j].ID
	})
	sort.Slice(g.Edges, func(i, j int) bool {
		return g.Edges[i].ID < g.Edges[j].ID
	})
	if len(g.Warnings) > 1 {
		sort.Strings(g.Warnings)
		dedup := g.Warnings[:0]
		for _, w := range g.Warnings {
			if len(dedup) == 0 || dedup[len(dedup)-1] != w {
				dedup = append(dedup, w)
			}
		}
		g.Warnings = dedup
	}
}

// Clone returns a deep copy of the Graph.
func (g *Graph) Clone() *Graph {
	if g == nil {
		return nil
	}
	out := &Graph{
		GeneratedAt: g.GeneratedAt,
		Nodes:       make([]GraphNode, len(g.Nodes)),
		Edges:       make([]GraphEdge, len(g.Edges)),
		Warnings:    make([]string, len(g.Warnings)),
	}
	copy(out.Warnings, g.Warnings)
	copy(out.Edges, g.Edges)
	for i, n := range g.Nodes {
		cp := n
		if n.Groups != nil {
			cp.Groups = make([]string, len(n.Groups))
			copy(cp.Groups, n.Groups)
		}
		if n.Metadata != nil {
			cp.Metadata = make(map[string]any, len(n.Metadata))
			for k, v := range n.Metadata {
				cp.Metadata[k] = v
			}
		}
		out.Nodes[i] = cp
	}
	return out
}

// ContentHash computes a stable digest of nodes, edges, and warnings (excluding GeneratedAt)
// so the engine can detect meaningful topology changes before publishing EventTopologyUpdated.
func (g *Graph) ContentHash() string {
	if g == nil {
		return ""
	}
	payload := struct {
		Nodes    []GraphNode `json:"nodes"`
		Edges    []GraphEdge `json:"edges"`
		Warnings []string    `json:"warnings"`
	}{
		Nodes:    g.Nodes,
		Edges:    g.Edges,
		Warnings: g.Warnings,
	}
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NodeByID returns a pointer to the node with the given ID, if present.
func (g *Graph) NodeByID(id string) (*GraphNode, bool) {
	if g == nil {
		return nil, false
	}
	for i := range g.Nodes {
		if g.Nodes[i].ID == id {
			return &g.Nodes[i], true
		}
	}
	return nil, false
}

// EdgesTo returns all edges whose Target equals targetID.
func (g *Graph) EdgesTo(targetID string) []GraphEdge {
	if g == nil {
		return nil
	}
	var out []GraphEdge
	for _, e := range g.Edges {
		if e.Target == targetID {
			out = append(out, e)
		}
	}
	return out
}

// EdgesFrom returns all edges whose Source equals sourceID.
func (g *Graph) EdgesFrom(sourceID string) []GraphEdge {
	if g == nil {
		return nil
	}
	var out []GraphEdge
	for _, e := range g.Edges {
		if e.Source == sourceID {
			out = append(out, e)
		}
	}
	return out
}
