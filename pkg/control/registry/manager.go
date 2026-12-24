package registry

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

// Manager owns the active DesiredState, handles atomic validated mutations & revisions,
// maintains the in-memory EphemeralStore, and publishes domain events on the Event Bus.
type Manager struct {
	mu          sync.RWMutex
	state       *model.DesiredState
	revisionID  int64
	stores      *store.Stores
	bus         *bus.Bus
	ephemeral   *EphemeralStore
}

// NewManager loads DesiredState from config.db and initializes the registry Manager.
func NewManager(ctx context.Context, stores *store.Stores, evBus *bus.Bus) (*Manager, error) {
	st, revID, err := stores.Config.LoadDesiredState(ctx)
	if err != nil {
		return nil, err
	}
	return &Manager{
		state:      st,
		revisionID: revID,
		stores:     stores,
		bus:        evBus,
		ephemeral:  NewEphemeralStore(evBus),
	}, nil
}

// State returns an immutable deep copy of the current DesiredState and its revision ID.
func (m *Manager) State() (*model.DesiredState, int64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Clone(), m.revisionID
}

// Ephemeral returns the in-memory TTL override store.
func (m *Manager) Ephemeral() *EphemeralStore {
	return m.ephemeral
}

// Plan validates candidate state and computes the diff against the active state without mutating anything.
func (m *Manager) Plan(candidate *model.DesiredState) (*model.DesiredState, StateDiff, ValidationErrors) {
	clone := candidate.Clone()
	if errs := NormalizeAndValidate(clone); len(errs) > 0 {
		return nil, StateDiff{}, errs
	}
	cur, _ := m.State()
	return clone, Diff(cur, clone), nil
}

// Apply validates and atomically persists a full DesiredState.
// If there are no effective changes, it is a no-op and returns changed=false without creating a redundant revision.
func (m *Manager) Apply(ctx context.Context, candidate *model.DesiredState, actor, summary string) (*model.ConfigRevision, StateDiff, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	next := candidate.Clone()
	if errs := NormalizeAndValidate(next); len(errs) > 0 {
		return nil, StateDiff{}, false, errs
	}
	diff := Diff(m.state, next)
	if !diff.Changed {
		return nil, diff, false, nil
	}
	if summary == "" {
		summary = "declarative apply: " + diff.Summary
	}
	rev, err := m.stores.Config.SaveDesiredState(ctx, next, actor, summary, diff.Summary)
	if err != nil {
		return nil, diff, false, err
	}

	prev := m.state
	m.state = next
	m.revisionID = rev.ID

	m.unlinkRemovedDevices(ctx, prev, next)
	m.linkCurrentDevices(ctx, prev, next)
	m.emitStateEvents(prev, next, rev.ID, false)
	return rev, diff, true, nil
}

// Rollback restores a historical revision by ID atomically as a new revision.
func (m *Manager) Rollback(ctx context.Context, targetRevID int64, actor string) (*model.ConfigRevision, StateDiff, error) {
	_, targetState, err := m.stores.Config.GetRevision(ctx, targetRevID)
	if err != nil {
		return nil, StateDiff{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	next := targetState.Clone()
	if errs := NormalizeAndValidate(next); len(errs) > 0 {
		return nil, StateDiff{}, errs
	}
	diff := Diff(m.state, next)
	summary := fmt.Sprintf("rollback to revision %d (%s)", targetRevID, diff.Summary)
	rev, err := m.stores.Config.SaveDesiredState(ctx, next, actor, summary, diff.Summary)
	if err != nil {
		return nil, diff, err
	}

	prev := m.state
	m.state = next
	m.revisionID = rev.ID

	m.unlinkRemovedDevices(ctx, prev, next)
	m.linkCurrentDevices(ctx, prev, next)
	m.emitStateEvents(prev, next, rev.ID, true)
	return rev, diff, nil
}

// Mutate applies a function to a clone of DesiredState, validates, commits a revision, and emits events.
func (m *Manager) Mutate(ctx context.Context, actor, summary string, fn func(st *model.DesiredState) error) (*model.ConfigRevision, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	next := m.state.Clone()
	if err := fn(next); err != nil {
		return nil, err
	}
	if errs := NormalizeAndValidate(next); len(errs) > 0 {
		return nil, errs
	}
	diff := Diff(m.state, next)
	if !diff.Changed {
		return nil, nil
	}
	rev, err := m.stores.Config.SaveDesiredState(ctx, next, actor, summary, diff.Summary)
	if err != nil {
		return nil, err
	}
	prev := m.state
	m.state = next
	m.revisionID = rev.ID

	m.unlinkRemovedDevices(ctx, prev, next)
	m.linkCurrentDevices(ctx, prev, next)
	m.emitStateEvents(prev, next, rev.ID, false)
	return rev, nil
}

func (m *Manager) unlinkRemovedDevices(ctx context.Context, prev, next *model.DesiredState) {
	if m.stores == nil || m.stores.Telemetry == nil || prev == nil || next == nil {
		return
	}
	nextIDs := make(map[string]struct{}, len(next.Devices))
	for _, d := range next.Devices {
		nextIDs[d.ID] = struct{}{}
	}
	for _, d := range prev.Devices {
		if _, ok := nextIDs[d.ID]; !ok {
			_ = m.stores.Telemetry.UnlinkDiscoveredDevice(ctx, d.ID)
		}
	}
}

func (m *Manager) linkCurrentDevices(ctx context.Context, prev, next *model.DesiredState) {
	if m.stores == nil || m.stores.Telemetry == nil || next == nil {
		return
	}
	prevDevs := make(map[string]model.Device)
	if prev != nil {
		for _, d := range prev.Devices {
			prevDevs[d.ID] = d
		}
	}
	// First unlink devices whose MAC list changed so removed MACs do not stay bound to the old device ID.
	for _, d := range next.Devices {
		if old, existed := prevDevs[d.ID]; existed && !jsonEqual(old.MACs, d.MACs) {
			_ = m.stores.Telemetry.UnlinkDiscoveredDevice(ctx, d.ID)
		}
	}
	// Second pass links all current MACs for created or modified devices (preserving MAC transfers between devices).
	for _, d := range next.Devices {
		old, existed := prevDevs[d.ID]
		if !existed || !jsonEqual(old, d) {
			for _, mac := range d.MACs {
				_ = m.stores.Telemetry.LinkDiscoveredToDevice(ctx, mac, d.ID)
			}
		}
	}
}

// UpsertDevice creates or updates a known device by ID.
func (m *Manager) UpsertDevice(ctx context.Context, dev model.Device, actor string) (*model.Device, error) {
	if dev.ID == "" {
		dev.ID = uuid.NewString()
	}
	var saved model.Device
	_, err := m.Mutate(ctx, actor, fmt.Sprintf("upsert device %s", dev.Hostname), func(st *model.DesiredState) error {
		found := false
		for i := range st.Devices {
			if st.Devices[i].ID == dev.ID {
				st.Devices[i] = dev
				found = true
				break
			}
		}
		if !found {
			st.Devices = append(st.Devices, dev)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	cur, _ := m.State()
	for _, d := range cur.Devices {
		if d.ID == dev.ID {
			saved = d
			// Link any discovered records matching this device's MACs
			for _, mac := range d.MACs {
				_ = m.stores.Telemetry.LinkDiscoveredToDevice(ctx, mac, d.ID)
			}
			return &saved, nil
		}
	}
	return &dev, nil
}

// DeleteDevice removes a known device by ID.
func (m *Manager) DeleteDevice(ctx context.Context, id, actor string) error {
	_, err := m.Mutate(ctx, actor, fmt.Sprintf("delete device %s", id), func(st *model.DesiredState) error {
		idx := -1
		for i, d := range st.Devices {
			if d.ID == id {
				idx = i
				break
			}
		}
		if idx == -1 {
			return store.ErrNotFound
		}
		st.Devices = append(st.Devices[:idx], st.Devices[idx+1:]...)
		// Remove dangling manual topology links for this device
		filtered := st.Topology.DeviceLinks[:0]
		for _, l := range st.Topology.DeviceLinks {
			if l.DeviceID != id {
				filtered = append(filtered, l)
			}
		}
		st.Topology.DeviceLinks = filtered
		return nil
	})
	return err
}

// PromoteDiscoveredDevice converts an unknown discovered MAC into a full known device.
func (m *Manager) PromoteDiscoveredDevice(ctx context.Context, mac string, dev model.Device, actor string) (*model.Device, error) {
	normMAC := strings.ToLower(strings.TrimSpace(mac))
	disc, err := m.stores.Telemetry.GetDiscovered(ctx, normMAC)
	if err != nil {
		return nil, err
	}
	if len(dev.MACs) == 0 {
		dev.MACs = []string{normMAC}
	} else {
		has := false
		for _, x := range dev.MACs {
			if strings.EqualFold(x, normMAC) {
				has = true
				break
			}
		}
		if !has {
			dev.MACs = append(dev.MACs, normMAC)
		}
	}
	if dev.Hostname == "" && disc.ObservedHostname != "" {
		dev.Hostname = strings.ToLower(disc.ObservedHostname)
	}
	return m.UpsertDevice(ctx, dev, actor)
}

// FindDeviceByMAC looks up a known device owning the given MAC address.
func (m *Manager) FindDeviceByMAC(mac string) (*model.Device, bool) {
	norm := strings.ToLower(strings.TrimSpace(mac))
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, d := range m.state.Devices {
		for _, dm := range d.MACs {
			if dm == norm {
				cp := d
				return &cp, true
			}
		}
	}
	return nil, false
}

// FindDeviceByIP looks up a known device with a matching static IPv4 reservation.
func (m *Manager) FindDeviceByIP(ip string) (*model.Device, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, d := range m.state.Devices {
		for _, r := range d.Reservations {
			if r.IPv4 == ip {
				cp := d
				return &cp, true
			}
		}
	}
	return nil, false
}

func (m *Manager) emitStateEvents(prev, next *model.DesiredState, revID int64, isRollback bool) {
	if m.bus == nil {
		return
	}
	if isRollback {
		m.bus.Publish(bus.Event{Type: bus.EventConfigRolledBack, Payload: revID})
	}
	m.bus.Publish(bus.Event{Type: bus.EventConfigApplied, Payload: revID})

	prevDevs := make(map[string]model.Device, len(prev.Devices))
	for _, d := range prev.Devices {
		prevDevs[d.ID] = d
	}
	nextDevs := make(map[string]model.Device, len(next.Devices))
	for _, d := range next.Devices {
		nextDevs[d.ID] = d
		old, exists := prevDevs[d.ID]
		if !exists || !jsonEqual(old, d) {
			m.bus.Publish(bus.Event{Type: bus.EventDeviceUpserted, Payload: d})
			if exists && !jsonEqual(old.Groups, d.Groups) {
				m.bus.Publish(bus.Event{Type: bus.EventDeviceGroupChanged, Payload: d})
			}
		}
	}
	for id, old := range prevDevs {
		if _, exists := nextDevs[id]; !exists {
			m.bus.Publish(bus.Event{Type: bus.EventDeviceDeleted, Payload: old})
		}
	}
}

// EphemeralStore holds in-memory runtime overrides with TTL (e.g. timed DNS adblock pause).
type EphemeralStore struct {
	mu     sync.RWMutex
	pauses map[string]model.DNSPause
	bus    *bus.Bus
}

func NewEphemeralStore(evBus *bus.Bus) *EphemeralStore {
	return &EphemeralStore{
		pauses: make(map[string]model.DNSPause),
		bus:    evBus,
	}
}

// SetDNSPause temporarily pauses DNS blocking for a scope ("global", "device:<id>", "group:<name>").
func (e *EphemeralStore) SetDNSPause(scope string, duration time.Duration, reason, createdBy string) model.DNSPause {
	p := model.DNSPause{
		Scope:     scope,
		Until:     time.Now().UTC().Add(duration),
		Reason:    reason,
		CreatedBy: createdBy,
	}
	e.mu.Lock()
	e.pauses[scope] = p
	e.mu.Unlock()
	if e.bus != nil {
		e.bus.Publish(bus.Event{Type: bus.EventDNSPauseChanged, Payload: p})
	}
	return p
}

// ClearDNSPause immediately removes a pause override.
func (e *EphemeralStore) ClearDNSPause(scope string) {
	e.mu.Lock()
	delete(e.pauses, scope)
	e.mu.Unlock()
	if e.bus != nil {
		e.bus.Publish(bus.Event{Type: bus.EventDNSPauseChanged, Payload: scope})
	}
}

// ActiveDNSPauses returns all unexpired DNS pauses, pruning expired ones.
func (e *EphemeralStore) ActiveDNSPauses() []model.DNSPause {
	now := time.Now().UTC()
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]model.DNSPause, 0, len(e.pauses))
	for k, p := range e.pauses {
		if now.After(p.Until) {
			delete(e.pauses, k)
			continue
		}
		out = append(out, p)
	}
	return out
}

// IsBlockingPaused reports whether blocking is currently paused for the global scope, device, or any of its groups.
func (e *EphemeralStore) IsBlockingPaused(deviceID string, groups []string) bool {
	now := time.Now().UTC()
	e.mu.RLock()
	defer e.mu.RUnlock()
	if p, ok := e.pauses["global"]; ok && now.Before(p.Until) {
		return true
	}
	if deviceID != "" {
		if p, ok := e.pauses["device:"+deviceID]; ok && now.Before(p.Until) {
			return true
		}
	}
	for _, g := range groups {
		if p, ok := e.pauses["group:"+g]; ok && now.Before(p.Until) {
			return true
		}
	}
	return false
}

// ExportPauses returns active pauses for graceful zero-downtime upgrade handoff.
func (e *EphemeralStore) ExportPauses() []model.DNSPause {
	return e.ActiveDNSPauses()
}

// ImportPauses restores unexpired pauses received during graceful upgrade handoff.
func (e *EphemeralStore) ImportPauses(pauses []model.DNSPause) {
	now := time.Now().UTC()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range pauses {
		if now.Before(p.Until) {
			e.pauses[p.Scope] = p
		}
	}
}
