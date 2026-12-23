package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/store"
)

// --- Monitor & Metrics ---

func (s *Server) handleMonitorOverview(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.Overview())
}

func (s *Server) handleMonitorDevices(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.DeviceStats())
}

func (s *Server) handleMonitorDeviceFlows(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.DeviceFlows(r.PathValue("id")))
}

func (s *Server) handleMonitorWAN(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.WANHealth())
}

func (s *Server) handleMonitorHost(w http.ResponseWriter, r *http.Request) {
	if s.deps.Monitor == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Monitor.HostHealth())
}

func (s *Server) handleMetricsQuery(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res := q.Get("resolution")
	if res == "" {
		res = "10s"
	}
	series := q.Get("series")
	if series == "" {
		writeErr(w, http.StatusBadRequest, "series parameter is required")
		return
	}
	label := q.Get("label")
	to := time.Now().UTC()
	from := to.Add(-1 * time.Hour)
	if v := q.Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			from = t
		}
	}
	if v := q.Get("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			to = t
		}
	}
	pts, err := s.deps.Stores.Telemetry.QueryMetrics(r.Context(), res, series, label, from, to)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pts)
}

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

// --- Topology ---

func (s *Server) handleGetTopologyConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Topology)
}

func (s *Server) handleUpdateTopologyConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.TopologyConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update topology config", func(st *model.DesiredState) error {
		st.Topology = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleUpsertInfraNode(w http.ResponseWriter, r *http.Request) {
	var node model.InfraNode
	if err := decodeJSON(r, &node); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		node.ID = id
	}
	if node.ID == "" {
		node.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert infra node "+node.Name, func(st *model.DesiredState) error {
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
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleDeleteInfraNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete infra node "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, n := range st.Topology.InfraNodes {
			if n.ID == id {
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
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleTopologyGraph(w http.ResponseWriter, r *http.Request) {
	if s.deps.Topology == nil {
		writeJSON(w, http.StatusOK, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Topology.Graph())
}

func (s *Server) handleTopologyPoll(w http.ResponseWriter, r *http.Request) {
	if s.deps.Topology == nil {
		writeErr(w, http.StatusServiceUnavailable, "topology subsystem not active")
		return
	}
	if err := s.deps.Topology.TriggerPoll(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Topology.Graph())
}

// --- Alerts ---

func (s *Server) handleGetAlertsConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.Alerts)
}

func (s *Server) handleUpdateAlertsConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.AlertsConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update alerts config", func(st *model.DesiredState) error {
		st.Alerts = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	unacked := r.URL.Query().Get("unacked") == "true"
	list, err := s.deps.Stores.Telemetry.ListAlerts(r.Context(), limit, unacked)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Stores.Telemetry.AcknowledgeAlert(r.Context(), id); err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": id})
}

// --- Maintenance & Upgrades ---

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
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "system.backup", filename, "")

	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	if fi, statErr := f.Stat(); statErr == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleSystemCompact(w http.ResponseWriter, r *http.Request) {
	before, after, err := s.deps.Stores.Telemetry.Compact(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	reclaimed := before - after
	if reclaimed < 0 {
		reclaimed = 0
	}
	_ = s.deps.Stores.Config.AppendAudit(r.Context(), s.actor(r), "system.compact", "telemetry.db",
		fmt.Sprintf("before=%d after=%d reclaimed=%d", before, after, reclaimed))
	writeJSON(w, http.StatusOK, map[string]any{
		"before_bytes":    before,
		"after_bytes":     after,
		"reclaimed_bytes": reclaimed,
	})
}

func (s *Server) handleUpgradeStatus(w http.ResponseWriter, r *http.Request) {
	if s.deps.Upgrade == nil {
		writeJSON(w, http.StatusOK, map[string]any{"version": s.deps.Version, "supported": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.Upgrade.Status())
}

func (s *Server) handleTriggerUpgrade(w http.ResponseWriter, r *http.Request) {
	if s.deps.Upgrade == nil {
		writeErr(w, http.StatusServiceUnavailable, "upgrade manager not active")
		return
	}
	var req struct {
		BinaryPath string `json:"binary_path"`
	}
	_ = decodeJSON(r, &req)
	if err := s.deps.Upgrade.TriggerUpgrade(r.Context(), req.BinaryPath); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "upgrading"})
}
