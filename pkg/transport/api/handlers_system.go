package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/control/auth"
	"github.com/elee1766/shepherd/pkg/support/lifecycle"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/monitor"
	"github.com/elee1766/shepherd/pkg/storage/store"
	"github.com/elee1766/shepherd/pkg/control/topology"
)

type AcknowledgedResponse struct {
	Acknowledged string `json:"acknowledged"`
}

type CompactResponse struct {
	BeforeBytes    int64 `json:"before_bytes"`
	AfterBytes     int64 `json:"after_bytes"`
	ReclaimedBytes int64 `json:"reclaimed_bytes"`
}

type TriggerUpgradeRequest struct {
	BinaryPath string `json:"binary_path,omitempty" doc:"Optional path to replacement shepherd binary"`
}

type UpgradeTriggeredResponse struct {
	Status string `json:"status"`
}

func (s *Server) registerSystemRoutes() {
	// --- Monitor & Metrics ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getMonitorOverview",
		Method:      http.MethodGet,
		Path:        "/api/v1/monitor/overview",
		Summary:     "Get unified bandwidth, WAN, host, DHCP, and DNS overview snapshot",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body monitor.OverviewSnapshot }, error) {
		if s.deps.Monitor == nil {
			return &struct{ Body monitor.OverviewSnapshot }{
				Body: monitor.OverviewSnapshot{
					Host: monitor.HostHealthSnapshot{Interfaces: []monitor.InterfaceStats{}},
					DNS:  monitor.DNSSummary{Upstreams: []monitor.DNSUpstreamSummary{}},
				},
			}, nil
		}
		ov := s.deps.Monitor.Overview()
		ov.Host.Interfaces = nonNilSlice(ov.Host.Interfaces)
		ov.DNS.Upstreams = nonNilSlice(ov.DNS.Upstreams)
		return &struct{ Body monitor.OverviewSnapshot }{Body: ov}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getMonitorDevices",
		Method:      http.MethodGet,
		Path:        "/api/v1/monitor/devices",
		Summary:     "Get live per-device bandwidth and active flow statistics",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body []monitor.DeviceTrafficStats }, error) {
		if s.deps.Monitor == nil {
			return &struct{ Body []monitor.DeviceTrafficStats }{Body: []monitor.DeviceTrafficStats{}}, nil
		}
		return &struct{ Body []monitor.DeviceTrafficStats }{Body: nonNilSlice(s.deps.Monitor.DeviceStats())}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getMonitorDeviceFlows",
		Method:      http.MethodGet,
		Path:        "/api/v1/monitor/devices/{id}/flows",
		Summary:     "Get live conntrack flows for a specific device",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body []monitor.FlowRecord }, error) {
		if s.deps.Monitor == nil {
			return &struct{ Body []monitor.FlowRecord }{Body: []monitor.FlowRecord{}}, nil
		}
		return &struct{ Body []monitor.FlowRecord }{Body: nonNilSlice(s.deps.Monitor.DeviceFlows(in.ID))}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getMonitorWAN",
		Method:      http.MethodGet,
		Path:        "/api/v1/monitor/wan",
		Summary:     "Get WAN connectivity, latency, jitter, packet loss, and IP health",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body monitor.WANHealthSnapshot }, error) {
		if s.deps.Monitor == nil {
			return &struct{ Body monitor.WANHealthSnapshot }{Body: monitor.WANHealthSnapshot{}}, nil
		}
		return &struct{ Body monitor.WANHealthSnapshot }{Body: s.deps.Monitor.WANHealth()}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getMonitorHost",
		Method:      http.MethodGet,
		Path:        "/api/v1/monitor/host",
		Summary:     "Get router host CPU, memory, disk, uptime, and NIC statistics",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body monitor.HostHealthSnapshot }, error) {
		if s.deps.Monitor == nil {
			return &struct{ Body monitor.HostHealthSnapshot }{
				Body: monitor.HostHealthSnapshot{Interfaces: []monitor.InterfaceStats{}},
			}, nil
		}
		h := s.deps.Monitor.HostHealth()
		h.Interfaces = nonNilSlice(h.Interfaces)
		return &struct{ Body monitor.HostHealthSnapshot }{Body: h}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "queryMetrics",
		Method:      http.MethodGet,
		Path:        "/api/v1/metrics/query",
		Summary:     "Query historical time-series metrics from the embedded TSDB",
		Description: "Required scope: readonly.",
		Tags:        []string{"Monitoring"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Resolution string `query:"resolution" doc:"Rollup resolution: 10s, 1m, or 1h (default 10s)"`
		Series     string `query:"series" doc:"Metric series name (required)"`
		Label      string `query:"label" doc:"Optional label filter"`
		From       string `query:"from" doc:"RFC3339 start timestamp (default now-1h)"`
		To         string `query:"to" doc:"RFC3339 end timestamp (default now)"`
	}) (*struct{ Body []model.MetricPoint }, error) {
		res := in.Resolution
		if res == "" {
			res = "10s"
		}
		if in.Series == "" {
			return nil, huma.Error400BadRequest("series parameter is required")
		}
		to := time.Now().UTC()
		from := to.Add(-1 * time.Hour)
		if in.From != "" {
			if t, err := time.Parse(time.RFC3339, in.From); err == nil {
				from = t
			}
		}
		if in.To != "" {
			if t, err := time.Parse(time.RFC3339, in.To); err == nil {
				to = t
			}
		}
		if s.deps.Monitor == nil {
			return &struct{ Body []model.MetricPoint }{Body: []model.MetricPoint{}}, nil
		}
		pts, err := s.deps.Monitor.QuerySeries(ctx, res, in.Series, in.Label, from, to)
		if err != nil {
			return nil, huma.Error400BadRequest(err.Error())
		}
		return &struct{ Body []model.MetricPoint }{Body: nonNilSlice(pts)}, nil
	})

	// --- Topology ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getTopologyConfig",
		Method:      http.MethodGet,
		Path:        "/api/v1/topology/config",
		Summary:     "Get LLDP, SNMP infra nodes, and manual link configuration",
		Description: "Required scope: readonly.",
		Tags:        []string{"Topology"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body model.TopologyConfig }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body model.TopologyConfig }{Body: redactTopologyForContext(ctx, st.Topology)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateTopologyConfig",
		Method:           http.MethodPut,
		Path:             "/api/v1/topology/config",
		Summary:          "Update topology discovery and manual link configuration",
		Description:      "Required scope: admin.",
		Tags:             []string{"Topology"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.TopologyConfig }) (*struct{ Body model.TopologyConfig }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "update topology config", func(st *model.DesiredState) error {
			st.Topology = in.Body
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body model.TopologyConfig }{Body: in.Body}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "createInfraNode",
		Method:           http.MethodPost,
		Path:             "/api/v1/topology/nodes",
		Summary:          "Create or update an infrastructure node (switch/AP)",
		Description:      "Required scope: admin.",
		Tags:             []string{"Topology"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.InfraNode }) (*struct{ Body model.InfraNode }, error) {
		return s.upsertInfraNode(ctx, "", in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateInfraNode",
		Method:           http.MethodPut,
		Path:             "/api/v1/topology/nodes/{id}",
		Summary:          "Update an infrastructure node by ID",
		Description:      "Required scope: admin.",
		Tags:             []string{"Topology"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct {
		ID   string `path:"id"`
		Body model.InfraNode
	}) (*struct{ Body model.InfraNode }, error) {
		return s.upsertInfraNode(ctx, in.ID, in.Body)
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "deleteInfraNode",
		Method:      http.MethodDelete,
		Path:        "/api/v1/topology/nodes/{id}",
		Summary:     "Delete an infrastructure node by ID",
		Description: "Required scope: admin.",
		Tags:        []string{"Topology"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body DeletedResponse }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "delete infra node "+in.ID, func(st *model.DesiredState) error {
			idx := -1
			for i, n := range st.Topology.InfraNodes {
				if n.ID == in.ID {
					idx = i
					break
				}
			}
			if idx == -1 {
				return store.ErrNotFound
			}
			st.Topology.InfraNodes = append(st.Topology.InfraNodes[:idx], st.Topology.InfraNodes[idx+1:]...)
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body DeletedResponse }{Body: DeletedResponse{Deleted: in.ID}}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getTopologyGraph",
		Method:      http.MethodGet,
		Path:        "/api/v1/topology/graph",
		Summary:     "Get the live L2/L3 network topology graph",
		Description: "Required scope: readonly.",
		Tags:        []string{"Topology"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body *topology.Graph }, error) {
		if s.deps.Topology == nil {
			return &struct{ Body *topology.Graph }{
				Body: &topology.Graph{Nodes: []topology.GraphNode{}, Edges: []topology.GraphEdge{}},
			}, nil
		}
		g := s.deps.Topology.Graph()
		if g == nil {
			g = &topology.Graph{Nodes: []topology.GraphNode{}, Edges: []topology.GraphEdge{}}
		}
		g.Nodes = nonNilSlice(g.Nodes)
		g.Edges = nonNilSlice(g.Edges)
		return &struct{ Body *topology.Graph }{Body: g}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "pollTopology",
		Method:      http.MethodPost,
		Path:        "/api/v1/topology/poll",
		Summary:     "Trigger an immediate SNMP/LLDP topology poll and return the updated graph",
		Description: "Required scope: admin.",
		Tags:        []string{"Topology"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body *topology.Graph }, error) {
		if s.deps.Topology == nil {
			return nil, huma.Error503ServiceUnavailable("topology subsystem not active")
		}
		if err := s.deps.Topology.TriggerPoll(ctx); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		g := s.deps.Topology.Graph()
		if g == nil {
			g = &topology.Graph{Nodes: []topology.GraphNode{}, Edges: []topology.GraphEdge{}}
		}
		g.Nodes = nonNilSlice(g.Nodes)
		g.Edges = nonNilSlice(g.Edges)
		return &struct{ Body *topology.Graph }{Body: g}, nil
	})

	// --- Alerts ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getAlertsConfig",
		Method:      http.MethodGet,
		Path:        "/api/v1/alerts/config",
		Summary:     "Get alert thresholds and notification rules",
		Description: "Required scope: readonly.",
		Tags:        []string{"Alerts"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body model.AlertsConfig }, error) {
		st, _ := s.deps.Registry.State()
		return &struct{ Body model.AlertsConfig }{Body: st.Alerts}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:      "updateAlertsConfig",
		Method:           http.MethodPut,
		Path:             "/api/v1/alerts/config",
		Summary:          "Update alert thresholds and notification rules",
		Description:      "Required scope: admin.",
		Tags:             []string{"Alerts"},
		Security:         authSecurity,
		Middlewares:      s.requireScope(auth.ScopeAdmin),
		SkipValidateBody: true,
	}, func(ctx context.Context, in *struct{ Body model.AlertsConfig }) (*struct{ Body model.AlertsConfig }, error) {
		_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "update alerts config", func(st *model.DesiredState) error {
			st.Alerts = in.Body
			return nil
		})
		if err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body model.AlertsConfig }{Body: in.Body}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "listAlerts",
		Method:      http.MethodGet,
		Path:        "/api/v1/alerts",
		Summary:     "List alert history",
		Description: "Required scope: readonly.",
		Tags:        []string{"Alerts"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, in *struct {
		Limit   int  `query:"limit" doc:"Maximum alerts to return"`
		Unacked bool `query:"unacked" doc:"Only return unacknowledged alerts when true"`
	}) (*struct{ Body []model.AlertRecord }, error) {
		list, err := s.deps.Stores.Telemetry.ListAlerts(ctx, in.Limit, in.Unacked)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body []model.AlertRecord }{Body: nonNilSlice(list)}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "ackAlert",
		Method:      http.MethodPost,
		Path:        "/api/v1/alerts/{id}/ack",
		Summary:     "Acknowledge an alert",
		Description: "Required scope: admin.",
		Tags:        []string{"Alerts"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, in *PathIDInput) (*struct{ Body AcknowledgedResponse }, error) {
		if err := s.deps.Stores.Telemetry.AcknowledgeAlert(ctx, in.ID); err != nil {
			return nil, mutationErr(err)
		}
		return &struct{ Body AcknowledgedResponse }{Body: AcknowledgedResponse{Acknowledged: in.ID}}, nil
	})

	// --- Maintenance & Upgrades ---

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "compactTelemetry",
		Method:      http.MethodPost,
		Path:        "/api/v1/system/compact",
		Summary:     "Checkpoint WAL and VACUUM telemetry.db to reclaim disk space",
		Description: "Required scope: admin.",
		Tags:        []string{"System"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeAdmin),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body CompactResponse }, error) {
		before, after, err := s.deps.Stores.Telemetry.Compact(ctx)
		if err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		reclaimed := before - after
		if reclaimed < 0 {
			reclaimed = 0
		}
		_ = s.deps.Stores.Config.AppendAudit(ctx, actorFromCtx(ctx), "system.compact", "telemetry.db",
			fmt.Sprintf("before=%d after=%d reclaimed=%d", before, after, reclaimed))
		return &struct{ Body CompactResponse }{
			Body: CompactResponse{
				BeforeBytes:    before,
				AfterBytes:     after,
				ReclaimedBytes: reclaimed,
			},
		}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID: "getUpgradeStatus",
		Method:      http.MethodGet,
		Path:        "/api/v1/system/upgrade",
		Summary:     "Get zero-downtime upgrade manager status and inherited listeners",
		Description: "Required scope: readonly.",
		Tags:        []string{"System"},
		Security:    authSecurity,
		Middlewares: s.requireScope(auth.ScopeReadOnly),
	}, func(ctx context.Context, _ *struct{}) (*struct{ Body lifecycle.UpgradeStatus }, error) {
		if s.deps.Upgrade == nil {
			return &struct{ Body lifecycle.UpgradeStatus }{
				Body: lifecycle.UpgradeStatus{
					Version:   s.deps.Version,
					Supported: false,
					Listeners: []string{},
				},
			}, nil
		}
		st := s.deps.Upgrade.Status()
		st.Listeners = nonNilSlice(st.Listeners)
		return &struct{ Body lifecycle.UpgradeStatus }{Body: st}, nil
	})

	huma.Register(s.humaAPI, huma.Operation{
		OperationID:   "triggerUpgrade",
		Method:        http.MethodPost,
		Path:          "/api/v1/system/upgrade",
		Summary:       "Trigger a zero-downtime graceful binary upgrade with FD handoff",
		Description:   "Required scope: admin.",
		Tags:          []string{"System"},
		Security:      authSecurity,
		Middlewares:   s.requireScope(auth.ScopeAdmin),
		DefaultStatus: http.StatusAccepted,
	}, func(ctx context.Context, in *struct{ Body *TriggerUpgradeRequest }) (*struct{ Body UpgradeTriggeredResponse }, error) {
		if s.deps.Upgrade == nil {
			return nil, huma.Error503ServiceUnavailable("upgrade manager not active")
		}
		binaryPath := ""
		if in.Body != nil {
			binaryPath = in.Body.BinaryPath
		}
		if err := s.deps.Upgrade.TriggerUpgrade(ctx, binaryPath); err != nil {
			return nil, huma.Error500InternalServerError(err.Error())
		}
		return &struct{ Body UpgradeTriggeredResponse }{Body: UpgradeTriggeredResponse{Status: "upgrading"}}, nil
	})
}

func (s *Server) upsertInfraNode(ctx context.Context, pathID string, node model.InfraNode) (*struct{ Body model.InfraNode }, error) {
	if pathID != "" {
		node.ID = pathID
	}
	if node.ID == "" {
		node.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(ctx, actorFromCtx(ctx), "upsert infra node "+node.Name, func(st *model.DesiredState) error {
		for i := range st.Topology.InfraNodes {
			if st.Topology.InfraNodes[i].ID == node.ID {
				st.Topology.InfraNodes[i] = node
				return nil
			}
		}
		st.Topology.InfraNodes = append(st.Topology.InfraNodes, node)
		return nil
	})
	if err != nil {
		return nil, mutationErr(err)
	}
	return &struct{ Body model.InfraNode }{Body: node}, nil
}

// --- Raw HTTP Handlers (Prometheus Text & SQLite Binary Download) ---

func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	if !st.System.MetricsPrometheusEnabled {
		writeErr(w, http.StatusNotFound, "prometheus metrics disabled")
		return
	}
	if s.deps.Monitor != nil && s.deps.Monitor.PrometheusHandler() != nil {
		s.deps.Monitor.PrometheusHandler().ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte("# HELP shepherd_up Shepherd daemon is up\n# TYPE shepherd_up gauge\nshepherd_up 1\n"))
}

func (s *Server) handleSystemBackup(w http.ResponseWriter, r *http.Request) {
	tmpDir, err := os.MkdirTemp("", "shepherd-backup-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	backupPath := filepath.Join(tmpDir, "config.db")
	if err := s.deps.Stores.Config.BackupTo(r.Context(), backupPath); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	f, err := os.Open(backupPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()

	filename := fmt.Sprintf("shepherd-config-%s.db", time.Now().UTC().Format("20060102-150405"))
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), actorFromCtx(r.Context()), "system.backup", filename, "")

	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	if fi, statErr := f.Stat(); statErr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}
