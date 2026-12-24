package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

const defaultReconcileInterval = 15 * time.Second

// ReconcileSummary reports the outcomes of a single reconciliation pass.
type ReconcileSummary struct {
	Checked    int       `json:"checked"`
	Validated  int       `json:"validated"`
	Applied    int       `json:"applied"`
	Superseded int       `json:"superseded"`
	Conflicted int       `json:"conflicted"`
	Invalid    int       `json:"invalid"`
	RanAt      time.Time `json:"ran_at"`
}

// Engine continuously validates, detects conflicts on, and policy-applies agent proposals,
// and manages curator data quality flags.
type Engine struct {
	reg    *registry.Manager
	stores *store.Stores
	bus    *bus.Bus
	logger *slog.Logger

	reconcileMu sync.Mutex

	runMu   sync.Mutex
	running bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewEngine constructs a background reconciliation engine.
func NewEngine(reg *registry.Manager, stores *store.Stores, evBus *bus.Bus, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Engine{
		reg:    reg,
		stores: stores,
		bus:    evBus,
		logger: logger,
	}
}

// Start launches the background reconciliation loop subscribed to proposal and config events
// alongside a periodic ticker driven by DesiredState.Reconcile.IntervalSec.
func (e *Engine) Start(ctx context.Context) {
	e.runMu.Lock()
	if e.running {
		e.runMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	var evCh <-chan bus.Event
	var unsub func()
	if e.bus != nil {
		evCh, unsub = e.bus.Subscribe(
			bus.EventProposalCreated,
			bus.EventConfigApplied,
			bus.EventConfigRolledBack,
		)
	}
	e.cancel = cancel
	e.running = true
	e.wg.Add(1)
	e.runMu.Unlock()

	go e.runLoop(runCtx, evCh, unsub)
}

// Stop stops the background reconciliation loop and waits for it to exit cleanly.
func (e *Engine) Stop() {
	e.runMu.Lock()
	if !e.running {
		e.runMu.Unlock()
		return
	}
	cancel := e.cancel
	e.cancel = nil
	e.running = false
	e.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
}

func (e *Engine) runLoop(ctx context.Context, evCh <-chan bus.Event, unsub func()) {
	defer e.wg.Done()
	if unsub != nil {
		defer unsub()
	}

	interval := e.reconcileInterval()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			configChanged := ev.Type == bus.EventConfigApplied || ev.Type == bus.EventConfigRolledBack
			// Drain any burst of buffered events before running a single pass.
		drain:
			for {
				select {
				case nextEv, ok := <-evCh:
					if !ok {
						return
					}
					if nextEv.Type == bus.EventConfigApplied || nextEv.Type == bus.EventConfigRolledBack {
						configChanged = true
					}
				default:
					break drain
				}
			}
			if configChanged {
				if nextInterval := e.reconcileInterval(); nextInterval != interval {
					ticker.Reset(nextInterval)
					interval = nextInterval
				}
			}
			if _, err := e.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
				e.logger.Warn("background reconcile failed", "error", err)
			}
		case <-ticker.C:
			if nextInterval := e.reconcileInterval(); nextInterval != interval {
				ticker.Reset(nextInterval)
				interval = nextInterval
			}
			if _, err := e.ReconcileOnce(ctx); err != nil && ctx.Err() == nil {
				e.logger.Warn("periodic reconcile failed", "error", err)
			}
		}
	}
}

func (e *Engine) reconcileInterval() time.Duration {
	if e.reg != nil {
		if st, _ := e.reg.State(); st != nil && st.Reconcile.IntervalSec > 0 {
			d := time.Duration(st.Reconcile.IntervalSec) * time.Second
			if d <= 0 {
				return defaultReconcileInterval
			}
			return d
		}
	}
	return defaultReconcileInterval
}

// SubmitProposal validates and stores a new agent proposal in pending state.
// If FlagID is provided, it verifies the flag exists and transitions it to in_review.
func (e *Engine) SubmitProposal(ctx context.Context, p model.Proposal, actor string) (*model.Proposal, error) {
	if err := ValidateProposalInput(&p); err != nil {
		return nil, err
	}

	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "unknown"
	}
	p.FlagID = strings.TrimSpace(p.FlagID)

	e.reconcileMu.Lock()
	defer e.reconcileMu.Unlock()

	var linkedFlag *model.DataFlag
	if p.FlagID != "" {
		f, err := e.stores.Config.GetDataFlag(ctx, p.FlagID)
		if err != nil {
			return nil, fmt.Errorf("linked flag %q: %w", p.FlagID, err)
		}
		if f.Status == model.FlagStatusResolved || f.Status == model.FlagStatusDismissed {
			return nil, fmt.Errorf("linked flag %q is already %s", f.ID, f.Status)
		}
		linkedFlag = f
	}

	now := time.Now().UTC()
	p.ID = uuid.NewString()
	p.Status = model.ProposalStatusPending
	p.ProposedBy = actor
	p.ValidationErrors = nil
	p.ConflictsWith = nil
	p.DiffSummary = ""
	p.AppliedRevisionID = 0
	p.ReviewedBy = ""
	p.ReviewNote = ""
	p.CreatedAt = now
	p.UpdatedAt = now
	p.ReconciledAt = nil
	p.ResolvedAt = nil

	if err := e.stores.Config.CreateProposal(ctx, p); err != nil {
		return nil, err
	}

	if linkedFlag != nil {
		linkedFlag.Status = model.FlagStatusInReview
		linkedFlag.LinkedProposalID = p.ID
		linkedFlag.UpdatedAt = now
		linkedFlag.ResolvedAt = nil
		if err := e.stores.Config.UpdateDataFlag(ctx, *linkedFlag); err != nil {
			return nil, err
		}
		e.publish(bus.EventFlagUpdated, *linkedFlag)
	}

	detail := fmt.Sprintf("kind=%s target=%s confidence=%.2f", p.Kind, p.TargetKey, p.Confidence)
	if p.Summary != "" {
		detail += " summary=" + p.Summary
	}
	_ = e.stores.Config.AppendAudit(ctx, actor, "proposal.submit", "proposal:"+p.ID, detail)
	e.publish(bus.EventProposalCreated, p)
	return &p, nil
}

// ApproveProposal manually approves and atomically applies an active proposal to DesiredState.
func (e *Engine) ApproveProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error) {
	e.reconcileMu.Lock()
	defer e.reconcileMu.Unlock()

	p, err := e.stores.Config.GetProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	if !p.IsActive() {
		return nil, fmt.Errorf("proposal %s is already %s", p.ID, p.Status)
	}

	reviewer = strings.TrimSpace(reviewer)
	if reviewer == "" {
		reviewer = "unknown"
	}

	rev, err := e.reg.Mutate(ctx, reviewer, proposalApplySummary(*p), func(st *model.DesiredState) error {
		return ApplyProposalToState(st, *p)
	})
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	p.Status = model.ProposalStatusApplied
	if rev != nil {
		p.AppliedRevisionID = rev.ID
		p.DiffSummary = rev.DiffSummary
	}
	p.ValidationErrors = nil
	p.ConflictsWith = nil
	p.ReviewedBy = reviewer
	p.ReviewNote = note
	p.UpdatedAt = now
	p.ResolvedAt = &now

	if err := e.stores.Config.UpdateProposal(ctx, *p); err != nil {
		return nil, err
	}

	if p.FlagID != "" {
		resNote := note
		if resNote == "" {
			resNote = fmt.Sprintf("resolved by proposal %s", p.ID)
		}
		e.resolveLinkedFlag(ctx, p.FlagID, p.ID, reviewer, resNote, now)
	}

	_ = e.stores.Config.AppendAudit(ctx, reviewer, "proposal.approve", "proposal:"+p.ID, fmt.Sprintf("revision=%d %s", p.AppliedRevisionID, note))
	e.publish(bus.EventProposalApplied, *p)
	e.publish(bus.EventProposalUpdated, *p)
	return p, nil
}

// RejectProposal marks an active proposal as rejected and re-opens its linked DataFlag if it was in_review for this proposal.
func (e *Engine) RejectProposal(ctx context.Context, id, reviewer, note string) (*model.Proposal, error) {
	e.reconcileMu.Lock()
	defer e.reconcileMu.Unlock()

	p, err := e.stores.Config.GetProposal(ctx, id)
	if err != nil {
		return nil, err
	}
	if !p.IsActive() {
		return nil, fmt.Errorf("proposal %s is already %s", p.ID, p.Status)
	}

	reviewer = strings.TrimSpace(reviewer)
	if reviewer == "" {
		reviewer = "unknown"
	}

	now := time.Now().UTC()
	p.Status = model.ProposalStatusRejected
	p.ReviewedBy = reviewer
	p.ReviewNote = note
	p.UpdatedAt = now
	p.ResolvedAt = &now

	if err := e.stores.Config.UpdateProposal(ctx, *p); err != nil {
		return nil, err
	}

	if p.FlagID != "" {
		if flag, err := e.stores.Config.GetDataFlag(ctx, p.FlagID); err == nil {
			if flag.Status == model.FlagStatusInReview && flag.LinkedProposalID == p.ID {
				flag.Status = model.FlagStatusOpen
				flag.LinkedProposalID = ""
				flag.UpdatedAt = now
				flag.ResolvedAt = nil
				if err := e.stores.Config.UpdateDataFlag(ctx, *flag); err == nil {
					e.publish(bus.EventFlagUpdated, *flag)
				}
			}
		}
	}

	_ = e.stores.Config.AppendAudit(ctx, reviewer, "proposal.reject", "proposal:"+p.ID, note)
	e.publish(bus.EventProposalUpdated, *p)
	return p, nil
}

// ReconcileOnce runs a single serialized pass over all active proposals:
// validating against live DesiredState, computing diffs, detecting cross-proposal conflicts,
// superseding no-ops, and auto-applying proposals permitted by policy.
func (e *Engine) ReconcileOnce(ctx context.Context) (ReconcileSummary, error) {
	e.reconcileMu.Lock()
	defer e.reconcileMu.Unlock()

	now := time.Now().UTC()
	summary := ReconcileSummary{RanAt: now}

	proposals, err := e.stores.Config.ListProposals(ctx, "active", "", 500)
	if err != nil {
		return summary, err
	}
	if len(proposals) == 0 {
		return summary, nil
	}

	liveInit, _ := e.reg.State()

	before := make([]model.Proposal, len(proposals))
	resolved := make([]bool, len(proposals))
	resolvedInPass := make(map[string]bool)

	// Phase 1: Validate all active proposals against liveInit and identify invalid / superseded ones
	// so invalid or superseded proposals never block valid replacements as conflicted.
	for i := range proposals {
		before[i] = snapshotProposal(proposals[i])
		p := &proposals[i]

		cand := liveInit.Clone()
		if applyErr := ApplyProposalToState(cand, *p); applyErr != nil {
			p.Status = model.ProposalStatusInvalid
			p.ValidationErrors = []string{applyErr.Error()}
			p.ConflictsWith = nil
			p.DiffSummary = ""
			resolved[i] = true
			resolvedInPass[p.ID] = true
			continue
		}
		if valErrs := registry.NormalizeAndValidate(cand); len(valErrs) > 0 {
			p.Status = model.ProposalStatusInvalid
			p.ValidationErrors = formatValidationErrors(valErrs)
			p.ConflictsWith = nil
			p.DiffSummary = ""
			resolved[i] = true
			resolvedInPass[p.ID] = true
			continue
		}
		diff := registry.Diff(liveInit, cand)
		if !diff.Changed {
			p.Status = model.ProposalStatusSuperseded
			p.ValidationErrors = nil
			p.ConflictsWith = nil
			p.DiffSummary = diff.Summary
			p.ResolvedAt = &now
			if p.FlagID != "" {
				e.resolveLinkedFlag(ctx, p.FlagID, p.ID, "reconciler", "superseded: desired state already up to date", now)
			}
			resolved[i] = true
			resolvedInPass[p.ID] = true
		}
	}

	// Phase 2: Bounded fixed-point loop across remaining unresolved active proposals.
	// If any proposal mutates live state or transitions to invalid/superseded, re-evaluate
	// remaining unresolved proposals so no proposal is left falsely conflicted against a
	// sibling that became invalid/superseded in the same pass.
	for pass := 0; pass <= len(proposals); pass++ {
		livePass, _ := e.reg.State()
		proposalKeys := make(map[string][]string)
		keyToIDs := make(map[string][]string)
		unresolvedCount := 0
		for i, p := range proposals {
			if resolved[i] {
				continue
			}
			unresolvedCount++
			keys := enrichedConflictKeys(p, livePass)
			proposalKeys[p.ID] = keys
			for _, k := range keys {
				keyToIDs[k] = append(keyToIDs[k], p.ID)
			}
		}
		if unresolvedCount == 0 {
			break
		}

		progressed := false
		for i := range proposals {
			if resolved[i] {
				continue
			}
			p := &proposals[i]
			live, _ := e.reg.State()
			cand := live.Clone()

			applyErr := ApplyProposalToState(cand, *p)
			if applyErr != nil {
				p.Status = model.ProposalStatusInvalid
				p.ValidationErrors = []string{applyErr.Error()}
				p.ConflictsWith = nil
				p.DiffSummary = ""
				resolved[i] = true
				resolvedInPass[p.ID] = true
				progressed = true
			} else if valErrs := registry.NormalizeAndValidate(cand); len(valErrs) > 0 {
				p.Status = model.ProposalStatusInvalid
				p.ValidationErrors = formatValidationErrors(valErrs)
				p.ConflictsWith = nil
				p.DiffSummary = ""
				resolved[i] = true
				resolvedInPass[p.ID] = true
				progressed = true
			} else {
				diff := registry.Diff(live, cand)
				if !diff.Changed {
					p.Status = model.ProposalStatusSuperseded
					p.ValidationErrors = nil
					p.ConflictsWith = nil
					p.DiffSummary = diff.Summary
					p.ResolvedAt = &now
					resolved[i] = true
					resolvedInPass[p.ID] = true
					progressed = true
					if p.FlagID != "" {
						e.resolveLinkedFlag(ctx, p.FlagID, p.ID, "reconciler", "superseded: desired state already up to date", now)
					}
				} else {
					conflicts := findConflicts(p.ID, proposalKeys[p.ID], keyToIDs, resolvedInPass)
					if len(conflicts) > 0 {
						p.Status = model.ProposalStatusConflicted
						p.ValidationErrors = nil
						p.ConflictsWith = conflicts
						p.DiffSummary = diff.Summary
					} else {
						p.Status = model.ProposalStatusValidated
						p.ValidationErrors = nil
						p.ConflictsWith = nil
						p.DiffSummary = diff.Summary

						if shouldAutoApply(live.Reconcile, *p) {
							actor := "reconciler (proposed by " + p.ProposedBy + ")"
							rev, mutErr := e.reg.Mutate(ctx, actor, proposalApplySummary(*p), func(st *model.DesiredState) error {
								return ApplyProposalToState(st, *p)
							})
							if mutErr != nil {
								var valErrs registry.ValidationErrors
								p.Status = model.ProposalStatusInvalid
								if errors.As(mutErr, &valErrs) {
									p.ValidationErrors = formatValidationErrors(valErrs)
								} else {
									p.ValidationErrors = []string{mutErr.Error()}
								}
								p.DiffSummary = ""
								resolved[i] = true
								resolvedInPass[p.ID] = true
								progressed = true
							} else if rev == nil {
								p.Status = model.ProposalStatusSuperseded
								p.ResolvedAt = &now
								resolved[i] = true
								resolvedInPass[p.ID] = true
								progressed = true
								if p.FlagID != "" {
									e.resolveLinkedFlag(ctx, p.FlagID, p.ID, "reconciler", "superseded: desired state already up to date", now)
								}
							} else {
								p.Status = model.ProposalStatusApplied
								p.AppliedRevisionID = rev.ID
								p.DiffSummary = rev.DiffSummary
								p.ReviewedBy = "reconciler"
								p.ResolvedAt = &now
								resolved[i] = true
								resolvedInPass[p.ID] = true
								progressed = true
								if p.FlagID != "" {
									e.resolveLinkedFlag(ctx, p.FlagID, p.ID, "reconciler", fmt.Sprintf("auto-applied via proposal %s", p.ID), now)
								}
								_ = e.stores.Config.AppendAudit(ctx, actor, "proposal.auto_apply", "proposal:"+p.ID, fmt.Sprintf("revision=%d", rev.ID))
								e.publish(bus.EventProposalApplied, *p)
							}
						}
					}
				}
			}
		}

		if !progressed {
			break
		}
	}

	for i := range proposals {
		p := &proposals[i]
		summary.Checked++
		switch p.Status {
		case model.ProposalStatusValidated:
			summary.Validated++
		case model.ProposalStatusApplied:
			summary.Applied++
		case model.ProposalStatusSuperseded:
			summary.Superseded++
		case model.ProposalStatusConflicted:
			summary.Conflicted++
		case model.ProposalStatusInvalid:
			summary.Invalid++
		}

		if proposalChanged(before[i], *p) || before[i].ReconciledAt == nil {
			p.ReconciledAt = &now
			p.UpdatedAt = now
			if err := e.stores.Config.UpdateProposal(ctx, *p); err != nil {
				return summary, err
			}
			e.publish(bus.EventProposalUpdated, *p)
		}
	}

	return summary, nil
}

// FlagData records a new data quality flag for curator agents to investigate and revise.
func (e *Engine) FlagData(ctx context.Context, f model.DataFlag, actor string) (*model.DataFlag, error) {
	f.TargetKind = strings.ToLower(strings.TrimSpace(f.TargetKind))
	if !isValidFlagTargetKind(f.TargetKind) {
		return nil, fmt.Errorf("invalid target_kind %q", f.TargetKind)
	}
	f.TargetID = strings.TrimSpace(f.TargetID)
	if f.TargetID == "" {
		return nil, errors.New("target_id is required")
	}
	f.Reason = strings.ToLower(strings.TrimSpace(f.Reason))
	if !isValidFlagReason(f.Reason) {
		return nil, fmt.Errorf("invalid flag reason %q", f.Reason)
	}
	f.Field = strings.TrimSpace(f.Field)
	f.Note = strings.TrimSpace(f.Note)

	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "unknown"
	}

	now := time.Now().UTC()
	f.ID = uuid.NewString()
	f.Status = model.FlagStatusOpen
	f.ReportedBy = actor
	f.LinkedProposalID = ""
	f.ResolvedBy = ""
	f.ResolutionNote = ""
	f.CreatedAt = now
	f.UpdatedAt = now
	f.ResolvedAt = nil

	if err := e.stores.Config.CreateDataFlag(ctx, f); err != nil {
		return nil, err
	}

	_ = e.stores.Config.AppendAudit(ctx, actor, "flag.create", "flag:"+f.ID, fmt.Sprintf("%s:%s reason=%s", f.TargetKind, f.TargetID, f.Reason))
	e.publish(bus.EventFlagCreated, f)
	return &f, nil
}

// ResolveFlag transitions a DataFlag to resolved, dismissed, open, or in_review.
func (e *Engine) ResolveFlag(ctx context.Context, id, status, reviewer, note string) (*model.DataFlag, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case model.FlagStatusResolved, model.FlagStatusDismissed, model.FlagStatusOpen, model.FlagStatusInReview:
	default:
		return nil, fmt.Errorf("invalid flag resolution status %q (must be resolved, dismissed, open, or in_review)", status)
	}

	e.reconcileMu.Lock()
	defer e.reconcileMu.Unlock()

	f, err := e.stores.Config.GetDataFlag(ctx, id)
	if err != nil {
		return nil, err
	}

	reviewer = strings.TrimSpace(reviewer)
	if reviewer == "" {
		reviewer = "unknown"
	}

	now := time.Now().UTC()
	f.Status = status
	f.UpdatedAt = now
	switch status {
	case model.FlagStatusOpen:
		f.LinkedProposalID = ""
		f.ResolvedBy = ""
		f.ResolutionNote = note
		f.ResolvedAt = nil
	case model.FlagStatusInReview:
		f.ResolvedBy = ""
		f.ResolutionNote = note
		f.ResolvedAt = nil
	default:
		f.ResolvedBy = reviewer
		f.ResolutionNote = note
		f.ResolvedAt = &now
	}

	if err := e.stores.Config.UpdateDataFlag(ctx, *f); err != nil {
		return nil, err
	}

	_ = e.stores.Config.AppendAudit(ctx, reviewer, "flag."+status, "flag:"+f.ID, note)
	e.publish(bus.EventFlagUpdated, *f)
	return f, nil
}

func (e *Engine) resolveLinkedFlag(ctx context.Context, flagID, proposalID, resolver, note string, now time.Time) {
	flag, err := e.stores.Config.GetDataFlag(ctx, flagID)
	if err != nil {
		return
	}
	if flag.Status == model.FlagStatusResolved || flag.Status == model.FlagStatusDismissed {
		return
	}
	flag.Status = model.FlagStatusResolved
	flag.LinkedProposalID = proposalID
	flag.ResolvedBy = resolver
	flag.ResolutionNote = note
	flag.UpdatedAt = now
	flag.ResolvedAt = &now
	if err := e.stores.Config.UpdateDataFlag(ctx, *flag); err == nil {
		e.publish(bus.EventFlagUpdated, *flag)
	}
}

func (e *Engine) publish(evType bus.EventType, payload any) {
	if e.bus != nil {
		e.bus.Publish(bus.Event{Type: evType, Payload: payload})
	}
}

func shouldAutoApply(cfg model.ReconcileConfig, p model.Proposal) bool {
	if !cfg.Enabled {
		return false
	}
	action := cfg.KindPolicies[p.Kind]
	if action == "" {
		action = cfg.DefaultAction
	}
	if action != model.ReconcileActionAutoApply {
		return false
	}
	return p.Confidence >= cfg.MinAutoApplyConfidence
}

func enrichedConflictKeys(p model.Proposal, live *model.DesiredState) []string {
	keys := ExtractConflictKeys(p)
	if live == nil {
		return keys
	}
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		seen[k] = struct{}{}
	}
	add := func(k string) {
		if k != "" {
			seen[k] = struct{}{}
		}
	}

	addDeviceKeys := func(d model.Device) {
		if id := strings.TrimSpace(d.ID); id != "" {
			add("device:" + id)
		}
		if host := strings.ToLower(strings.TrimSpace(d.Hostname)); host != "" {
			add("hostname:" + host)
		}
		for _, a := range d.Aliases {
			if na := strings.ToLower(strings.TrimSpace(a)); na != "" {
				add("hostname:" + na)
			}
		}
		for _, m := range d.MACs {
			if nm := normMAC(m); nm != "" {
				add("mac:" + nm)
			}
		}
		for _, r := range d.Reservations {
			if ip := normIPv4(r.IPv4); ip != "" {
				add("ipv4:" + ip)
			}
			if iid := normIPv6IIDKey(r.NetworkID, r.IPv6InterfaceID); iid != "" {
				add("ipv6:" + iid)
			}
		}
	}

	switch p.Kind {
	case model.ProposalUpsertDevice:
		var dev model.Device
		if json.Unmarshal(p.Payload, &dev) == nil {
			id := strings.TrimSpace(dev.ID)
			if id != "" {
				for _, d := range live.Devices {
					if d.ID == id {
						addDeviceKeys(d)
						break
					}
				}
			} else if normHost := strings.ToLower(strings.TrimSpace(dev.Hostname)); normHost != "" {
				for _, d := range live.Devices {
					if strings.EqualFold(d.Hostname, normHost) && sharesAnyMAC(d.MACs, dev.MACs) {
						addDeviceKeys(d)
						break
					}
				}
			}
		}

	case model.ProposalDeleteDevice:
		var pl idPayload
		if json.Unmarshal(p.Payload, &pl) == nil {
			id := strings.TrimSpace(pl.ID)
			for _, d := range live.Devices {
				if d.ID == id {
					addDeviceKeys(d)
					break
				}
			}
		}

	case model.ProposalUpsertDNSRecord:
		var rec model.DNSRecord
		if json.Unmarshal(p.Payload, &rec) == nil {
			id := strings.TrimSpace(rec.ID)
			if id != "" {
				for _, r := range live.DNS.CustomRecords {
					if r.ID == id {
						domain := normDomain(r.Domain)
						typ := strings.ToUpper(strings.TrimSpace(r.Type))
						if domain != "" && typ != "" {
							add("dns_record:" + domain + "/" + typ)
						}
						break
					}
				}
			} else {
				domain := normDomain(rec.Domain)
				typ := strings.ToUpper(strings.TrimSpace(rec.Type))
				if domain != "" && typ != "" {
					for _, r := range live.DNS.CustomRecords {
						if normDomain(r.Domain) == domain && strings.EqualFold(strings.TrimSpace(r.Type), typ) {
							if rid := strings.TrimSpace(r.ID); rid != "" {
								add("dns_record:" + rid)
							}
							break
						}
					}
				}
			}
		}

	case model.ProposalDeleteDNSRecord:
		var pl idPayload
		if json.Unmarshal(p.Payload, &pl) == nil {
			id := strings.TrimSpace(pl.ID)
			for _, r := range live.DNS.CustomRecords {
				if r.ID == id {
					domain := normDomain(r.Domain)
					typ := strings.ToUpper(strings.TrimSpace(r.Type))
					if domain != "" && typ != "" {
						add("dns_record:" + domain + "/" + typ)
					}
					break
				}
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

func findConflicts(selfID string, keys []string, keyToIDs map[string][]string, resolved map[string]bool) []string {
	seen := make(map[string]struct{})
	for _, k := range keys {
		for _, otherID := range keyToIDs[k] {
			if otherID == selfID || resolved[otherID] {
				continue
			}
			seen[otherID] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func formatValidationErrors(errs registry.ValidationErrors) []string {
	out := make([]string, len(errs))
	for i, e := range errs {
		out[i] = e.Error()
	}
	return out
}

func proposalApplySummary(p model.Proposal) string {
	if s := strings.TrimSpace(p.Summary); s != "" {
		return s
	}
	if p.TargetKey != "" {
		return fmt.Sprintf("proposal %s (%s)", p.Kind, p.TargetKey)
	}
	return fmt.Sprintf("proposal %s (%s)", p.Kind, p.ID)
}

func snapshotProposal(p model.Proposal) model.Proposal {
	cp := p
	cp.ValidationErrors = slices.Clone(p.ValidationErrors)
	cp.ConflictsWith = slices.Clone(p.ConflictsWith)
	return cp
}

func proposalChanged(a, b model.Proposal) bool {
	if a.Status != b.Status ||
		a.DiffSummary != b.DiffSummary ||
		a.AppliedRevisionID != b.AppliedRevisionID ||
		a.ReviewedBy != b.ReviewedBy {
		return true
	}
	if !slices.Equal(a.ValidationErrors, b.ValidationErrors) {
		return true
	}
	if !slices.Equal(a.ConflictsWith, b.ConflictsWith) {
		return true
	}
	if (a.ResolvedAt == nil) != (b.ResolvedAt == nil) {
		return true
	}
	return false
}

func isValidFlagTargetKind(kind string) bool {
	switch kind {
	case "device", "network", "dns_record", "group", "infra_node", "device_link", "dns_config":
		return true
	default:
		return false
	}
}

func isValidFlagReason(reason string) bool {
	switch reason {
	case model.FlagReasonOutdated,
		model.FlagReasonPossiblyIncorrect,
		model.FlagReasonStale,
		model.FlagReasonDuplicate,
		model.FlagReasonMissingMetadata:
		return true
	default:
		return false
	}
}
