package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/store"
)

func (s *Server) handleGetDNSConfig(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS)
}

func (s *Server) handleUpdateDNSConfig(w http.ResponseWriter, r *http.Request) {
	var cfg model.DNSConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "update dns config", func(st *model.DesiredState) error {
		st.DNS = cfg
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleListDNSRecords(w http.ResponseWriter, r *http.Request) {
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS.CustomRecords)
}

func (s *Server) handleUpsertDNSRecord(w http.ResponseWriter, r *http.Request) {
	var rec model.DNSRecord
	if err := decodeJSON(r, &rec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		rec.ID = id
	}
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert dns record "+rec.Domain, func(st *model.DesiredState) error {
		for i := range st.DNS.CustomRecords {
			if st.DNS.CustomRecords[i].ID == rec.ID {
				st.DNS.CustomRecords[i] = rec
				return nil
			}
		}
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, rec)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete dns record "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, rec := range st.DNS.CustomRecords {
			if rec.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.DNS.CustomRecords = append(st.DNS.CustomRecords[:idx], st.DNS.CustomRecords[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS != nil {
		writeJSON(w, http.StatusOK, s.deps.DNS.BlocklistStatus())
		return
	}
	st, _ := s.deps.Registry.State()
	writeJSON(w, http.StatusOK, st.DNS.Blocklists)
}

func (s *Server) handleUpsertBlocklist(w http.ResponseWriter, r *http.Request) {
	var bl model.Blocklist
	if err := decodeJSON(r, &bl); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("id"); id != "" {
		bl.ID = id
	}
	if bl.ID == "" {
		bl.ID = uuid.NewString()
	}
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "upsert blocklist "+bl.Name, func(st *model.DesiredState) error {
		for i := range st.DNS.Blocklists {
			if st.DNS.Blocklists[i].ID == bl.ID {
				st.DNS.Blocklists[i] = bl
				return nil
			}
		}
		st.DNS.Blocklists = append(st.DNS.Blocklists, bl)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, bl)
}

func (s *Server) handleDeleteBlocklist(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, err := s.deps.Registry.Mutate(r.Context(), s.actor(r), "delete blocklist "+id, func(st *model.DesiredState) error {
		idx := -1
		for i, bl := range st.DNS.Blocklists {
			if bl.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.DNS.Blocklists = append(st.DNS.Blocklists[:idx], st.DNS.Blocklists[idx+1:]...)
		return nil
	})
	if err != nil {
		writeMutationErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleRefreshBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeErr(w, http.StatusServiceUnavailable, "dns subsystem not active")
		return
	}
	if err := s.deps.DNS.RefreshBlocklists(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.BlocklistStatus())
}

func (s *Server) handleListDNSPauses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Registry.Ephemeral().ActiveDNSPauses())
}

func (s *Server) handleSetDNSPause(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope           string `json:"scope"` // global, device:<id>, group:<name>
		DurationSeconds int    `json:"duration_seconds"`
		Reason          string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Scope == "" {
		req.Scope = "global"
	}
	if req.DurationSeconds <= 0 || req.DurationSeconds > 86400 {
		writeErr(w, http.StatusBadRequest, "duration_seconds must be between 1 and 86400")
		return
	}
	p := s.deps.Registry.Ephemeral().SetDNSPause(req.Scope, time.Duration(req.DurationSeconds)*time.Second, req.Reason, s.actor(r))
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleClearDNSPause(w http.ResponseWriter, r *http.Request) {
	scope := r.PathValue("scope")
	s.deps.Registry.Ephemeral().ClearDNSPause(scope)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": scope})
}

func (s *Server) handleQueryDNSLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	entries, err := s.deps.Stores.Telemetry.QueryDNSLog(r.Context(), store.DNSQueryFilter{
		ClientIP: q.Get("client_ip"),
		DeviceID: q.Get("device_id"),
		Domain:   q.Get("domain"),
		Action:   q.Get("action"),
		Limit:    limit,
		Offset:   offset,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) handleDNSStats(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.Stats())
}

func (s *Server) handleDNSDeviceStats(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	writeJSON(w, http.StatusOK, s.deps.DNS.DeviceStats())
}

func (s *Server) handleDNSTest(w http.ResponseWriter, r *http.Request) {
	if s.deps.DNS == nil {
		writeErr(w, http.StatusServiceUnavailable, "dns subsystem not active")
		return
	}
	var req struct {
		Domain   string `json:"domain"`
		QType    string `json:"qtype"`
		ClientIP string `json:"client_ip"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.deps.DNS.TestDomain(r.Context(), req.Domain, req.QType, req.ClientIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
