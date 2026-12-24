package reconcile_test

import (
	"context"
	"encoding/json"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/elee1766/shepherd/pkg/support/bus"
	"github.com/elee1766/shepherd/pkg/model"
	"github.com/elee1766/shepherd/pkg/control/reconcile"
	"github.com/elee1766/shepherd/pkg/control/registry"
	"github.com/elee1766/shepherd/pkg/storage/store"
)

type testHarness struct {
	stores *store.Stores
	bus    *bus.Bus
	reg    *registry.Manager
	eng    *reconcile.Engine
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	evBus := bus.New(128)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("new registry: %v", err)
	}

	// Seed a LAN network so device IPv4 reservations validate cleanly.
	_, err = reg.Mutate(ctx, "test-setup", "seed lan network", func(st *model.DesiredState) error {
		st.Networks = append(st.Networks, model.Network{
			ID:          "lan",
			Name:        "Primary LAN",
			Interface:   "eth0",
			Enabled:     true,
			IPv4CIDR:    "192.168.0.0/24",
			IPv4Gateway: "192.168.0.1",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed lan network: %v", err)
	}

	eng := reconcile.NewEngine(reg, stores, evBus, nil)
	return &testHarness{
		stores: stores,
		bus:    evBus,
		reg:    reg,
		eng:    eng,
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal json: %v", err)
	}
	return json.RawMessage(b)
}

func TestProposalSubmitValidateUnderRequireApproval(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Agent A submits a proposal for a new device.
	dev := model.Device{
		Hostname: "nas",
		MACs:     []string{"aa:bb:cc:dd:ee:01"},
		Groups:   []string{"servers"},
		Reservations: []model.Reservation{
			{NetworkID: "lan", IPv4: "192.168.0.50"},
		},
	}
	created, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind:       model.ProposalUpsertDevice,
		Payload:    mustJSON(t, dev),
		Summary:    "Add NAS device",
		Rationale:  "Observed on LAN with static lease",
		Confidence: 0.9,
	}, "agent-a")
	if err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}
	if created.Status != model.ProposalStatusPending {
		t.Fatalf("expected status pending, got %q", created.Status)
	}
	if created.TargetKey != "device:nas" {
		t.Fatalf("expected target_key device:nas, got %q", created.TargetKey)
	}
	if created.ProposedBy != "agent-a" {
		t.Fatalf("expected proposed_by agent-a, got %q", created.ProposedBy)
	}

	// Agent B queries active/pending proposals and sees it pending.
	pending, err := h.stores.Config.ListProposals(ctx, model.ProposalStatusPending, "", 50)
	if err != nil {
		t.Fatalf("ListProposals: %v", err)
	}
	if len(pending) != 1 || pending[0].ID != created.ID {
		t.Fatalf("expected 1 pending proposal (%s), got %+v", created.ID, pending)
	}

	// Default policy is require_approval: ReconcileOnce validates & computes diff,
	// stays validated, and does NOT mutate live state.
	_, revBefore := h.reg.State()
	summary, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if summary.Checked != 1 || summary.Validated != 1 || summary.Applied != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	afterRec, err := h.stores.Config.GetProposal(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetProposal: %v", err)
	}
	if afterRec.Status != model.ProposalStatusValidated {
		t.Fatalf("expected validated, got %q", afterRec.Status)
	}
	if afterRec.DiffSummary == "" || !strings.Contains(afterRec.DiffSummary, "+1 added") {
		t.Fatalf("expected non-empty diff summary with +1 added, got %q", afterRec.DiffSummary)
	}
	if afterRec.ReconciledAt == nil {
		t.Fatalf("expected ReconciledAt to be set")
	}

	live, revAfter := h.reg.State()
	if revAfter != revBefore || len(live.Devices) != 0 {
		t.Fatalf("live state must not mutate under require_approval (rev %d->%d, devices=%d)", revBefore, revAfter, len(live.Devices))
	}

	// Manual approval applies atomically and creates a revision.
	approved, err := h.eng.ApproveProposal(ctx, created.ID, "admin", "looks good")
	if err != nil {
		t.Fatalf("ApproveProposal: %v", err)
	}
	if approved.Status != model.ProposalStatusApplied {
		t.Fatalf("expected applied, got %q", approved.Status)
	}
	if approved.AppliedRevisionID <= revBefore {
		t.Fatalf("expected new revision id > %d, got %d", revBefore, approved.AppliedRevisionID)
	}
	if approved.ReviewedBy != "admin" || approved.ReviewNote != "looks good" || approved.ResolvedAt == nil {
		t.Fatalf("unexpected review metadata: %+v", approved)
	}

	live, _ = h.reg.State()
	if len(live.Devices) != 1 || live.Devices[0].Hostname != "nas" {
		t.Fatalf("expected nas in live state, got %+v", live.Devices)
	}

	// Re-approving a terminal proposal must fail.
	if _, err := h.eng.ApproveProposal(ctx, created.ID, "admin", "again"); err == nil {
		t.Fatalf("expected error re-approving applied proposal")
	}
}

func TestAutoApplyPolicyAndConfidenceThreshold(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Enable auto_apply specifically for upsert_dns_record with MinAutoApplyConfidence = 0.8.
	_, err := h.reg.Mutate(ctx, "admin", "configure auto_apply for dns records", func(st *model.DesiredState) error {
		st.Reconcile.Enabled = true
		st.Reconcile.DefaultAction = model.ReconcileActionRequireApproval
		st.Reconcile.MinAutoApplyConfidence = 0.8
		st.Reconcile.KindPolicies[model.ProposalUpsertDNSRecord] = model.ReconcileActionAutoApply
		return nil
	})
	if err != nil {
		t.Fatalf("configure policy: %v", err)
	}

	highConf, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDNSRecord,
		Payload: mustJSON(t, model.DNSRecord{
			Domain:  "media.a",
			Type:    "A",
			Value:   "192.168.0.20",
			TTL:     300,
			Enabled: true,
		}),
		Summary:    "Add media.a A record",
		Confidence: 0.95,
	}, "dns-agent")
	if err != nil {
		t.Fatalf("submit highConf: %v", err)
	}

	lowConf, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDNSRecord,
		Payload: mustJSON(t, model.DNSRecord{
			Domain:  "maybe.a",
			Type:    "A",
			Value:   "192.168.0.21",
			TTL:     300,
			Enabled: true,
		}),
		Summary:    "Add maybe.a A record",
		Confidence: 0.5,
	}, "dns-agent")
	if err != nil {
		t.Fatalf("submit lowConf: %v", err)
	}

	summary, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if summary.Checked != 2 || summary.Applied != 1 || summary.Validated != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	gotHigh, err := h.stores.Config.GetProposal(ctx, highConf.ID)
	if err != nil {
		t.Fatalf("get highConf: %v", err)
	}
	if gotHigh.Status != model.ProposalStatusApplied {
		t.Fatalf("expected high-confidence proposal applied, got %q", gotHigh.Status)
	}
	if gotHigh.AppliedRevisionID == 0 || gotHigh.ReviewedBy != "reconciler" || gotHigh.ResolvedAt == nil {
		t.Fatalf("expected applied revision & reconciler metadata, got %+v", gotHigh)
	}

	// Verify real ConfigRevision persisted in config.db.
	rev, revState, err := h.stores.Config.GetRevision(ctx, gotHigh.AppliedRevisionID)
	if err != nil {
		t.Fatalf("GetRevision(%d): %v", gotHigh.AppliedRevisionID, err)
	}
	if rev.Actor != "reconciler (proposed by dns-agent)" {
		t.Fatalf("unexpected revision actor: %q", rev.Actor)
	}
	if len(revState.DNS.CustomRecords) != 1 || revState.DNS.CustomRecords[0].Domain != "media.a" {
		t.Fatalf("expected media.a in revision state, got %+v", revState.DNS.CustomRecords)
	}

	gotLow, err := h.stores.Config.GetProposal(ctx, lowConf.ID)
	if err != nil {
		t.Fatalf("get lowConf: %v", err)
	}
	if gotLow.Status != model.ProposalStatusValidated {
		t.Fatalf("expected low-confidence proposal validated (not auto-applied), got %q", gotLow.Status)
	}
	if gotLow.AppliedRevisionID != 0 {
		t.Fatalf("low-confidence proposal should not have applied revision, got %d", gotLow.AppliedRevisionID)
	}
}

func TestCrossProposalConflictDetectionAndUnblock(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Even with auto_apply enabled, conflicted proposals must NEVER auto-apply.
	_, err := h.reg.Mutate(ctx, "admin", "enable auto_apply", func(st *model.DesiredState) error {
		st.Reconcile.Enabled = true
		st.Reconcile.DefaultAction = model.ReconcileActionAutoApply
		st.Reconcile.MinAutoApplyConfidence = 0.5
		return nil
	})
	if err != nil {
		t.Fatalf("configure policy: %v", err)
	}

	p1, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "box-alpha",
			MACs:     []string{"aa:bb:cc:dd:ee:11"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.99"},
			},
		}),
		Summary:    "Reserve .99 for box-alpha",
		Confidence: 0.95,
	}, "agent-1")
	if err != nil {
		t.Fatalf("submit p1: %v", err)
	}

	p2, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "box-beta",
			MACs:     []string{"aa:bb:cc:dd:ee:22"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.99"},
			},
		}),
		Summary:    "Reserve .99 for box-beta",
		Confidence: 0.95,
	}, "agent-2")
	if err != nil {
		t.Fatalf("submit p2: %v", err)
	}

	s1, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce #1: %v", err)
	}
	if s1.Conflicted != 2 || s1.Applied != 0 {
		t.Fatalf("expected both proposals conflicted and 0 applied, got %+v", s1)
	}

	got1, _ := h.stores.Config.GetProposal(ctx, p1.ID)
	got2, _ := h.stores.Config.GetProposal(ctx, p2.ID)
	if got1.Status != model.ProposalStatusConflicted || !slices.Equal(got1.ConflictsWith, []string{p2.ID}) {
		t.Fatalf("expected p1 conflicted with [%s], got status=%q conflicts=%v", p2.ID, got1.Status, got1.ConflictsWith)
	}
	if got2.Status != model.ProposalStatusConflicted || !slices.Equal(got2.ConflictsWith, []string{p1.ID}) {
		t.Fatalf("expected p2 conflicted with [%s], got status=%q conflicts=%v", p1.ID, got2.Status, got2.ConflictsWith)
	}

	live, _ := h.reg.State()
	if len(live.Devices) != 0 {
		t.Fatalf("conflicted proposals must not mutate live state, got %+v", live.Devices)
	}

	// Reject p2 -> next reconcile pass unblocks p1 (and auto-applies it under auto_apply policy).
	if _, err := h.eng.RejectProposal(ctx, p2.ID, "admin", "box-alpha owns .99"); err != nil {
		t.Fatalf("RejectProposal: %v", err)
	}

	s2, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce #2: %v", err)
	}
	if s2.Checked != 1 || s2.Applied != 1 || s2.Conflicted != 0 {
		t.Fatalf("expected p1 unblocked and auto-applied, got %+v", s2)
	}

	got1, _ = h.stores.Config.GetProposal(ctx, p1.ID)
	if got1.Status != model.ProposalStatusApplied || len(got1.ConflictsWith) != 0 {
		t.Fatalf("expected p1 applied with no conflicts, got status=%q conflicts=%v", got1.Status, got1.ConflictsWith)
	}

	live, _ = h.reg.State()
	if len(live.Devices) != 1 || live.Devices[0].Hostname != "box-alpha" {
		t.Fatalf("expected box-alpha in live state, got %+v", live.Devices)
	}
}

func TestNoOpAutoSupersede(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Pre-populate a user rule and DNS record in live state.
	_, err := h.reg.Mutate(ctx, "admin", "seed dns rule and record", func(st *model.DesiredState) error {
		st.DNS.UserRules = append(st.DNS.UserRules, "||tracker.example.com^")
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, model.DNSRecord{
			ID:      "rec-1",
			Domain:  "existing.a",
			Type:    "A",
			Value:   "192.168.0.10",
			TTL:     300,
			Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed state: %v", err)
	}

	pRule, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind:       model.ProposalAddUserRule,
		Payload:    mustJSON(t, map[string]string{"rule": "||tracker.example.com^"}),
		Summary:    "Block tracker.example.com",
		Confidence: 0.9,
	}, "scout")
	if err != nil {
		t.Fatalf("submit rule proposal: %v", err)
	}

	pRec, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDNSRecord,
		Payload: mustJSON(t, model.DNSRecord{
			Domain:  "existing.a",
			Type:    "A",
			Value:   "192.168.0.10",
			TTL:     300,
			Enabled: true,
		}),
		Summary:    "Ensure existing.a record",
		Confidence: 0.9,
	}, "scout")
	if err != nil {
		t.Fatalf("submit dns record proposal: %v", err)
	}

	s, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if s.Checked != 2 || s.Superseded != 2 {
		t.Fatalf("expected 2 superseded proposals, got %+v", s)
	}

	for _, id := range []string{pRule.ID, pRec.ID} {
		got, err := h.stores.Config.GetProposal(ctx, id)
		if err != nil {
			t.Fatalf("GetProposal(%s): %v", id, err)
		}
		if got.Status != model.ProposalStatusSuperseded || got.ResolvedAt == nil {
			t.Fatalf("expected proposal %s superseded with ResolvedAt, got status=%q resolvedAt=%v", id, got.Status, got.ResolvedAt)
		}
	}
}

func TestDataFlagCuratorWorkflow(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Seed existing device "nanami".
	_, err := h.reg.UpsertDevice(ctx, model.Device{
		ID:       "dev-nanami",
		Hostname: "nanami",
		MACs:     []string{"aa:bb:cc:dd:ee:42"},
		Notes:    "old note",
		Groups:   []string{"trusted"},
	}, "admin")
	if err != nil {
		t.Fatalf("seed nanami: %v", err)
	}

	// 1. Scout agent flags nanami as possibly_incorrect -> open.
	flag, err := h.eng.FlagData(ctx, model.DataFlag{
		TargetKind: "device",
		TargetID:   "dev-nanami",
		Field:      "notes",
		Reason:     model.FlagReasonPossiblyIncorrect,
		Note:       "Hardware description looks outdated",
	}, "scout-agent")
	if err != nil {
		t.Fatalf("FlagData: %v", err)
	}
	if flag.Status != model.FlagStatusOpen || flag.ReportedBy != "scout-agent" {
		t.Fatalf("unexpected flag: %+v", flag)
	}

	// 2. Curator submits first upsert_device proposal linked to flag -> flag becomes in_review.
	p1, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-nanami",
			Hostname: "nanami",
			MACs:     []string{"aa:bb:cc:dd:ee:42"},
			Notes:    "wrong guess",
			Groups:   []string{"trusted"},
		}),
		Summary:    "Update nanami notes (draft 1)",
		Confidence: 0.7,
		FlagID:     flag.ID,
	}, "curator-1")
	if err != nil {
		t.Fatalf("SubmitProposal p1: %v", err)
	}

	gotFlag, err := h.stores.Config.GetDataFlag(ctx, flag.ID)
	if err != nil {
		t.Fatalf("GetDataFlag: %v", err)
	}
	if gotFlag.Status != model.FlagStatusInReview || gotFlag.LinkedProposalID != p1.ID {
		t.Fatalf("expected flag in_review linked to %s, got status=%q linked=%q", p1.ID, gotFlag.Status, gotFlag.LinkedProposalID)
	}

	// 3. Rejecting p1 re-opens the flag to open (clearing linked_proposal_id).
	if _, err := h.eng.RejectProposal(ctx, p1.ID, "admin", "inaccurate note"); err != nil {
		t.Fatalf("RejectProposal p1: %v", err)
	}

	gotFlag, _ = h.stores.Config.GetDataFlag(ctx, flag.ID)
	if gotFlag.Status != model.FlagStatusOpen || gotFlag.LinkedProposalID != "" {
		t.Fatalf("expected flag reopened to open with empty linked_proposal_id, got status=%q linked=%q", gotFlag.Status, gotFlag.LinkedProposalID)
	}

	// 4. Second curator submits corrected proposal linked to the same flag -> in_review.
	p2, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-nanami",
			Hostname: "nanami",
			MACs:     []string{"aa:bb:cc:dd:ee:42"},
			Notes:    "ThinkPad X270 running Linux",
			Groups:   []string{"trusted"},
		}),
		Summary:    "Update nanami notes (verified)",
		Confidence: 0.92,
		FlagID:     flag.ID,
	}, "curator-2")
	if err != nil {
		t.Fatalf("SubmitProposal p2: %v", err)
	}

	gotFlag, _ = h.stores.Config.GetDataFlag(ctx, flag.ID)
	if gotFlag.Status != model.FlagStatusInReview || gotFlag.LinkedProposalID != p2.ID {
		t.Fatalf("expected flag in_review linked to %s, got status=%q linked=%q", p2.ID, gotFlag.Status, gotFlag.LinkedProposalID)
	}

	// 5. Approve p2 -> flag automatically transitions to resolved.
	if _, err := h.eng.ApproveProposal(ctx, p2.ID, "admin", "confirmed"); err != nil {
		t.Fatalf("ApproveProposal p2: %v", err)
	}

	gotFlag, _ = h.stores.Config.GetDataFlag(ctx, flag.ID)
	if gotFlag.Status != model.FlagStatusResolved || gotFlag.ResolvedAt == nil || gotFlag.ResolvedBy != "admin" {
		t.Fatalf("expected flag auto-resolved by admin, got %+v", gotFlag)
	}

	// Also verify ResolveFlag reopen & dismiss transitions.
	reopened, err := h.eng.ResolveFlag(ctx, flag.ID, model.FlagStatusOpen, "admin", "double checking")
	if err != nil {
		t.Fatalf("ResolveFlag reopen: %v", err)
	}
	if reopened.Status != model.FlagStatusOpen || reopened.ResolvedAt != nil || reopened.LinkedProposalID != "" {
		t.Fatalf("unexpected reopened flag: %+v", reopened)
	}

	dismissed, err := h.eng.ResolveFlag(ctx, flag.ID, model.FlagStatusDismissed, "admin", "no longer relevant")
	if err != nil {
		t.Fatalf("ResolveFlag dismiss: %v", err)
	}
	if dismissed.Status != model.FlagStatusDismissed || dismissed.ResolvedAt == nil {
		t.Fatalf("unexpected dismissed flag: %+v", dismissed)
	}
}

func TestAutoApplyAutoResolvesLinkedFlag(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	_, err := h.reg.Mutate(ctx, "admin", "enable auto_apply for devices", func(st *model.DesiredState) error {
		st.Reconcile.Enabled = true
		st.Reconcile.MinAutoApplyConfidence = 0.8
		st.Reconcile.KindPolicies[model.ProposalUpsertDevice] = model.ReconcileActionAutoApply
		st.Devices = append(st.Devices, model.Device{
			ID:       "dev-nanami",
			Hostname: "nanami",
			MACs:     []string{"aa:bb:cc:dd:ee:42"},
			Notes:    "stale",
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed state: %v", err)
	}

	flag, err := h.eng.FlagData(ctx, model.DataFlag{
		TargetKind: "device",
		TargetID:   "dev-nanami",
		Reason:     model.FlagReasonOutdated,
		Note:       "Needs updated note",
	}, "scout")
	if err != nil {
		t.Fatalf("FlagData: %v", err)
	}

	p, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-nanami",
			Hostname: "nanami",
			MACs:     []string{"aa:bb:cc:dd:ee:42"},
			Notes:    "fresh",
		}),
		Confidence: 0.95,
		FlagID:     flag.ID,
	}, "curator")
	if err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}

	if _, err := h.eng.ReconcileOnce(ctx); err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}

	gotProp, _ := h.stores.Config.GetProposal(ctx, p.ID)
	if gotProp.Status != model.ProposalStatusApplied {
		t.Fatalf("expected proposal applied, got %q", gotProp.Status)
	}

	gotFlag, _ := h.stores.Config.GetDataFlag(ctx, flag.ID)
	if gotFlag.Status != model.FlagStatusResolved || gotFlag.ResolvedBy != "reconciler" || gotFlag.ResolvedAt == nil {
		t.Fatalf("expected flag auto-resolved by reconciler, got %+v", gotFlag)
	}
}

func TestInvalidProposalMarkedInvalidWithValidationErrors(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// IP outside LAN CIDR and bad MAC should fail NormalizeAndValidate.
	p, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "broken-dev",
			MACs:     []string{"not-a-mac"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "10.0.0.99"},
			},
		}),
		Confidence: 0.9,
	}, "agent-x")
	if err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}

	s, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if s.Invalid != 1 {
		t.Fatalf("expected 1 invalid proposal, got %+v", s)
	}

	got, _ := h.stores.Config.GetProposal(ctx, p.ID)
	if got.Status != model.ProposalStatusInvalid || len(got.ValidationErrors) == 0 {
		t.Fatalf("expected invalid with validation errors, got status=%q errs=%v", got.Status, got.ValidationErrors)
	}
}

func TestAllProposalKindsApplyAndConflictKeys(t *testing.T) {
	st := model.DefaultDesiredState()

	steps := []struct {
		kind      string
		payload   any
		targetKey string
		wantKey   string
	}{
		{
			kind: model.ProposalUpsertNetwork,
			payload: model.Network{
				ID:          "iot-vlan",
				Name:        "IoT",
				Interface:   "eth0.20",
				Enabled:     true,
				IPv4CIDR:    "192.168.20.0/24",
				IPv4Gateway: "192.168.20.1",
			},
			targetKey: "network:iot-vlan",
			wantKey:   "interface:eth0.20",
		},
		{
			kind: model.ProposalUpsertGroup,
			payload: model.DeviceGroup{
				Name:        "cameras",
				Description: "Security cameras",
			},
			targetKey: "group:cameras",
			wantKey:   "group:cameras",
		},
		{
			kind: model.ProposalUpsertDevice,
			payload: model.Device{
				ID:       "cam-1",
				Hostname: "front-cam",
				MACs:     []string{"AA:BB:CC:DD:EE:99"},
				Groups:   []string{"cameras"},
				Reservations: []model.Reservation{
					{NetworkID: "iot-vlan", IPv4: "192.168.20.10"},
				},
			},
			targetKey: "device:cam-1",
			wantKey:   "mac:aa:bb:cc:dd:ee:99",
		},
		{
			kind: model.ProposalUpsertInfraNode,
			payload: model.InfraNode{
				ID:           "sw-core",
				Name:         "Core Switch",
				Kind:         "switch",
				ParentNodeID: "router",
			},
			targetKey: "infra_node:sw-core",
			wantKey:   "infra_node:sw-core",
		},
		{
			kind: model.ProposalUpsertDeviceLink,
			payload: model.ManualDeviceLink{
				DeviceID:       "cam-1",
				InfraNodeID:    "sw-core",
				Port:           "4",
				ConnectionType: "wired",
			},
			targetKey: "device_link:cam-1",
			wantKey:   "device_link:cam-1",
		},
		{
			kind: model.ProposalUpsertDNSRecord,
			payload: model.DNSRecord{
				ID:      "dns-cam",
				Domain:  "cam.a",
				Type:    "A",
				Value:   "192.168.20.10",
				TTL:     60,
				Enabled: true,
			},
			targetKey: "dns_record:cam.a/A",
			wantKey:   "dns_record:cam.a/A",
		},
		{
			kind:      model.ProposalAddUserRule,
			payload:   map[string]string{"rule": "||ads.test^"},
			targetKey: "user_rule:||ads.test^",
			wantKey:   "user_rule:||ads.test^",
		},
		{
			kind:      model.ProposalRemoveUserRule,
			payload:   map[string]string{"rule": "||ads.test^"},
			targetKey: "user_rule:||ads.test^",
			wantKey:   "user_rule:||ads.test^",
		},
		{
			kind:      model.ProposalDeleteDNSRecord,
			payload:   map[string]string{"id": "dns-cam"},
			targetKey: "dns_record:dns-cam",
			wantKey:   "dns_record:dns-cam",
		},
		{
			kind:      model.ProposalDeleteDeviceLink,
			payload:   map[string]string{"device_id": "cam-1"},
			targetKey: "device_link:cam-1",
			wantKey:   "device_link:cam-1",
		},
		{
			kind:      model.ProposalDeleteInfraNode,
			payload:   map[string]string{"id": "sw-core"},
			targetKey: "infra_node:sw-core",
			wantKey:   "infra_node:sw-core",
		},
		{
			kind:      model.ProposalDeleteDevice,
			payload:   map[string]string{"id": "cam-1"},
			targetKey: "device:cam-1",
			wantKey:   "device:cam-1",
		},
		{
			kind:      model.ProposalDeleteGroup,
			payload:   map[string]string{"name": "cameras"},
			targetKey: "group:cameras",
			wantKey:   "group:cameras",
		},
		{
			kind:      model.ProposalDeleteNetwork,
			payload:   map[string]string{"id": "iot-vlan"},
			targetKey: "network:iot-vlan",
			wantKey:   "network:iot-vlan",
		},
	}

	for _, step := range steps {
		p := model.Proposal{
			Kind:       step.kind,
			Payload:    mustJSON(t, step.payload),
			Confidence: 0.75,
		}
		if err := reconcile.ValidateProposalInput(&p); err != nil {
			t.Fatalf("ValidateProposalInput(%s): %v", step.kind, err)
		}
		if p.TargetKey != step.targetKey {
			t.Fatalf("%s: expected target_key %q, got %q", step.kind, step.targetKey, p.TargetKey)
		}
		keys := reconcile.ExtractConflictKeys(p)
		if !slices.Contains(keys, step.wantKey) {
			t.Fatalf("%s: expected conflict key %q in %v", step.kind, step.wantKey, keys)
		}
		if err := reconcile.ApplyProposalToState(st, p); err != nil {
			t.Fatalf("ApplyProposalToState(%s): %v", step.kind, err)
		}
		if errs := registry.NormalizeAndValidate(st); len(errs) > 0 {
			t.Fatalf("NormalizeAndValidate after %s: %v", step.kind, errs)
		}
	}

	if len(st.Devices) != 0 || len(st.Networks) != 0 || len(st.DNS.CustomRecords) != 0 || len(st.DNS.UserRules) != 0 {
		t.Fatalf("expected clean state after full upsert+delete cycle, got devices=%d networks=%d records=%d rules=%d",
			len(st.Devices), len(st.Networks), len(st.DNS.CustomRecords), len(st.DNS.UserRules))
	}
}

func TestBackgroundStartReactsToProposalCreated(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	h := newTestHarness(t)
	evCh, unsub := h.bus.Subscribe(bus.EventProposalUpdated)
	defer unsub()

	h.eng.Start(ctx)
	defer h.eng.Stop()

	created, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind:       model.ProposalAddUserRule,
		Payload:    mustJSON(t, map[string]string{"rule": "||banner.example^"}),
		Summary:    "Block banner.example",
		Confidence: 0.8,
	}, "bg-agent")
	if err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}

	select {
	case ev := <-evCh:
		got, ok := ev.Payload.(model.Proposal)
		if !ok {
			t.Fatalf("expected model.Proposal payload, got %T", ev.Payload)
		}
		if got.ID != created.ID || got.Status != model.ProposalStatusValidated {
			t.Fatalf("expected proposal %s validated by background engine, got id=%s status=%q", created.ID, got.ID, got.Status)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for background reconciler to process proposal.created")
	}
}

func TestInvalidAndSupersededProposalsDoNotBlockValidReplacement(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	// Seed an existing device so we can test both invalid and superseded conflicts.
	_, err := h.reg.Mutate(ctx, "admin", "seed existing device", func(st *model.DesiredState) error {
		st.Reconcile.Enabled = true
		st.Reconcile.DefaultAction = model.ReconcileActionAutoApply
		st.Reconcile.MinAutoApplyConfidence = 0.5
		st.Devices = append(st.Devices, model.Device{
			ID:       "dev-existing",
			Hostname: "existing",
			MACs:     []string{"aa:bb:cc:dd:ee:10"},
			Notes:    "v1",
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.10"},
			},
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed state: %v", err)
	}

	// 1. Invalid proposal (bad MAC) targeting hostname "nas" + IP .50 alongside a valid replacement.
	pBad, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "nas",
			MACs:     []string{"not-a-valid-mac"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.50"},
			},
		}),
		Confidence: 0.9,
	}, "agent-bad")
	if err != nil {
		t.Fatalf("submit pBad: %v", err)
	}
	pGood, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "nas",
			MACs:     []string{"aa:bb:cc:dd:ee:50"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.50"},
			},
		}),
		Confidence: 0.9,
	}, "agent-good")
	if err != nil {
		t.Fatalf("submit pGood: %v", err)
	}

	// 2. Valid update submitted BEFORE a no-op superseded proposal touching the same device.
	pUpdate, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-existing",
			Hostname: "existing",
			MACs:     []string{"aa:bb:cc:dd:ee:10"},
			Notes:    "v2",
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.10"},
			},
		}),
		Confidence: 0.9,
	}, "agent-update")
	if err != nil {
		t.Fatalf("submit pUpdate: %v", err)
	}
	pNoop, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-existing",
			Hostname: "existing",
			MACs:     []string{"aa:bb:cc:dd:ee:10"},
			Notes:    "v1",
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.10"},
			},
		}),
		Confidence: 0.9,
	}, "agent-noop")
	if err != nil {
		t.Fatalf("submit pNoop: %v", err)
	}

	s, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if s.Invalid != 1 || s.Superseded != 1 || s.Applied != 2 || s.Conflicted != 0 {
		t.Fatalf("unexpected summary: %+v (want invalid=1 superseded=1 applied=2 conflicted=0)", s)
	}

	gotBad, _ := h.stores.Config.GetProposal(ctx, pBad.ID)
	gotGood, _ := h.stores.Config.GetProposal(ctx, pGood.ID)
	gotUpdate, _ := h.stores.Config.GetProposal(ctx, pUpdate.ID)
	gotNoop, _ := h.stores.Config.GetProposal(ctx, pNoop.ID)

	if gotBad.Status != model.ProposalStatusInvalid {
		t.Errorf("pBad status = %q, want invalid", gotBad.Status)
	}
	if gotGood.Status != model.ProposalStatusApplied {
		t.Errorf("pGood status = %q, want applied (must not be blocked by invalid proposal)", gotGood.Status)
	}
	if gotNoop.Status != model.ProposalStatusSuperseded {
		t.Errorf("pNoop status = %q, want superseded", gotNoop.Status)
	}
	if gotUpdate.Status != model.ProposalStatusApplied {
		t.Errorf("pUpdate status = %q, want applied (must not be blocked by superseded proposal)", gotUpdate.Status)
	}
}

func TestEnrichedConflictKeysOnRenameUpsert(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t)

	_, err := h.reg.Mutate(ctx, "admin", "seed device and dns record", func(st *model.DesiredState) error {
		st.Devices = append(st.Devices, model.Device{
			ID:       "dev-1",
			Hostname: "old-box",
			MACs:     []string{"aa:bb:cc:dd:ee:01"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.50"},
			},
		})
		st.DNS.CustomRecords = append(st.DNS.CustomRecords, model.DNSRecord{
			ID:      "rec-1",
			Domain:  "old.a",
			Type:    "A",
			Value:   "192.168.0.50",
			TTL:     60,
			Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed state: %v", err)
	}

	// Proposal 1 renames dev-1 away from "old-box" and changes its MAC/IP.
	pRenameDev, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			ID:       "dev-1",
			Hostname: "new-box",
			MACs:     []string{"aa:bb:cc:dd:ee:99"},
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.51"},
			},
		}),
		Confidence: 0.9,
	}, "agent-1")
	if err != nil {
		t.Fatalf("submit pRenameDev: %v", err)
	}
	// Proposal 2 deletes dev-1 via another proposal or modifies a different device using old-box's MAC/hostname?
	// Note: a new device taking old-box would fail live validation against dev-1, whereas a second update touching
	// dev-1 by old hostname+MAC (no ID) or delete_device(dev-1) or two valid proposals sharing old keys conflicts!
	// Even better: Proposal 2 updates dev-1 without specifying ID (matching old hostname + old MAC).
	pTouchOldDev, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDevice,
		Payload: mustJSON(t, model.Device{
			Hostname: "old-box",
			MACs:     []string{"aa:bb:cc:dd:ee:01"},
			Notes:    "updated note",
			Reservations: []model.Reservation{
				{NetworkID: "lan", IPv4: "192.168.0.50"},
			},
		}),
		Confidence: 0.9,
	}, "agent-2")
	if err != nil {
		t.Fatalf("submit pTouchOldDev: %v", err)
	}

	// Proposal 3 renames DNS record rec-1 from old.a to new.a.
	pRenameDNS, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDNSRecord,
		Payload: mustJSON(t, model.DNSRecord{
			ID:      "rec-1",
			Domain:  "new.a",
			Type:    "A",
			Value:   "192.168.0.51",
			TTL:     60,
			Enabled: true,
		}),
		Confidence: 0.9,
	}, "agent-1")
	if err != nil {
		t.Fatalf("submit pRenameDNS: %v", err)
	}
	// Proposal 4 updates old.a/A without specifying ID.
	pTouchOldDNS, err := h.eng.SubmitProposal(ctx, model.Proposal{
		Kind: model.ProposalUpsertDNSRecord,
		Payload: mustJSON(t, model.DNSRecord{
			Domain:  "old.a",
			Type:    "A",
			Value:   "192.168.0.99",
			TTL:     60,
			Enabled: true,
		}),
		Confidence: 0.9,
	}, "agent-2")
	if err != nil {
		t.Fatalf("submit pTouchOldDNS: %v", err)
	}

	s, err := h.eng.ReconcileOnce(ctx)
	if err != nil {
		t.Fatalf("ReconcileOnce: %v", err)
	}
	if s.Conflicted != 4 {
		t.Fatalf("expected all 4 rename/old-target proposals conflicted, got %+v", s)
	}

	for _, pair := range [][2]string{
		{pRenameDev.ID, pTouchOldDev.ID},
		{pRenameDNS.ID, pTouchOldDNS.ID},
	} {
		a, _ := h.stores.Config.GetProposal(ctx, pair[0])
		b, _ := h.stores.Config.GetProposal(ctx, pair[1])
		if a.Status != model.ProposalStatusConflicted || !slices.Contains(a.ConflictsWith, pair[1]) {
			t.Errorf("expected %s conflicted with %s, got status=%q conflicts=%v", pair[0], pair[1], a.Status, a.ConflictsWith)
		}
		if b.Status != model.ProposalStatusConflicted || !slices.Contains(b.ConflictsWith, pair[0]) {
			t.Errorf("expected %s conflicted with %s, got status=%q conflicts=%v", pair[1], pair[0], b.Status, b.ConflictsWith)
		}
	}
}

func TestReconcileOnceFixedPointUnblocksConflictedWhenSiblingInvalidated(t *testing.T) {
	for _, autoApplyDevices := range []bool{false, true} {
		name := "require_approval"
		if autoApplyDevices {
			name = "auto_apply"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			h := newTestHarness(t)

			// Seed a temporary group and enable auto-apply for delete_group (and optionally upsert_device).
			_, err := h.reg.Mutate(ctx, "admin", "seed temp-grp and reconcile policy", func(st *model.DesiredState) error {
				st.Groups = append(st.Groups, model.DeviceGroup{Name: "temp-grp", Description: "Ephemeral group"})
				st.Reconcile.Enabled = true
				st.Reconcile.DefaultAction = model.ReconcileActionRequireApproval
				st.Reconcile.MinAutoApplyConfidence = 0.5
				st.Reconcile.KindPolicies[model.ProposalDeleteGroup] = model.ReconcileActionAutoApply
				if autoApplyDevices {
					st.Reconcile.KindPolicies[model.ProposalUpsertDevice] = model.ReconcileActionAutoApply
				}
				return nil
			})
			if err != nil {
				t.Fatalf("seed state: %v", err)
			}

			// P1 (evaluated first) and P2 (evaluated second) conflict on IPv4 192.168.0.50.
			// P2 depends on group "temp-grp".
			// P3 (evaluated third) deletes "temp-grp" and auto-applies, making P2 invalid!
			// A single ReconcileOnce pass must converge so P1 is NOT left falsely conflicted against P2.
			p1, err := h.eng.SubmitProposal(ctx, model.Proposal{
				Kind: model.ProposalUpsertDevice,
				Payload: mustJSON(t, model.Device{
					Hostname: "alpha",
					MACs:     []string{"aa:bb:cc:dd:ee:01"},
					Groups:   []string{"trusted"},
					Reservations: []model.Reservation{
						{NetworkID: "lan", IPv4: "192.168.0.50"},
					},
				}),
				Confidence: 0.9,
			}, "agent-1")
			if err != nil {
				t.Fatalf("submit p1: %v", err)
			}
			p2, err := h.eng.SubmitProposal(ctx, model.Proposal{
				Kind: model.ProposalUpsertDevice,
				Payload: mustJSON(t, model.Device{
					Hostname: "beta",
					MACs:     []string{"aa:bb:cc:dd:ee:02"},
					Groups:   []string{"temp-grp"},
					Reservations: []model.Reservation{
						{NetworkID: "lan", IPv4: "192.168.0.50"},
					},
				}),
				Confidence: 0.9,
			}, "agent-2")
			if err != nil {
				t.Fatalf("submit p2: %v", err)
			}
			p3, err := h.eng.SubmitProposal(ctx, model.Proposal{
				Kind:       model.ProposalDeleteGroup,
				Payload:    mustJSON(t, map[string]string{"name": "temp-grp"}),
				Confidence: 0.9,
			}, "agent-3")
			if err != nil {
				t.Fatalf("submit p3: %v", err)
			}

			s, err := h.eng.ReconcileOnce(ctx)
			if err != nil {
				t.Fatalf("ReconcileOnce: %v", err)
			}

			wantP1Status := model.ProposalStatusValidated
			wantApplied := 1
			wantValidated := 1
			if autoApplyDevices {
				wantP1Status = model.ProposalStatusApplied
				wantApplied = 2
				wantValidated = 0
			}
			if s.Checked != 3 || s.Conflicted != 0 || s.Invalid != 1 || s.Applied != wantApplied || s.Validated != wantValidated {
				t.Fatalf("unexpected summary: %+v (want checked=3 conflicted=0 invalid=1 applied=%d validated=%d)", s, wantApplied, wantValidated)
			}

			got1, _ := h.stores.Config.GetProposal(ctx, p1.ID)
			got2, _ := h.stores.Config.GetProposal(ctx, p2.ID)
			got3, _ := h.stores.Config.GetProposal(ctx, p3.ID)

			if got1.Status != wantP1Status || len(got1.ConflictsWith) != 0 {
				t.Errorf("p1 = status:%q conflicts:%v, want status:%q with no conflicts", got1.Status, got1.ConflictsWith, wantP1Status)
			}
			if got2.Status != model.ProposalStatusInvalid || len(got2.ValidationErrors) == 0 {
				t.Errorf("p2 = status:%q errs:%v, want invalid", got2.Status, got2.ValidationErrors)
			}
			if got3.Status != model.ProposalStatusApplied {
				t.Errorf("p3 = status:%q, want applied", got3.Status)
			}
		})
	}
}

func TestReconcileIntervalOverflowFallsBackWithoutPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	stores, err := store.OpenPaths(ctx, filepath.Join(dir, "config.db"), filepath.Join(dir, "telemetry.db"))
	if err != nil {
		t.Fatalf("open stores: %v", err)
	}
	t.Cleanup(func() { _ = stores.Close() })

	// Persist a legacy state with an IntervalSec large enough to overflow time.Duration to <= 0.
	st := model.DefaultDesiredState()
	st.Reconcile.IntervalSec = int(math.MaxInt64/int64(time.Second)) + 10
	if _, err := stores.Config.SaveDesiredState(ctx, st, "legacy", "overflow interval", "overflow"); err != nil {
		t.Fatalf("SaveDesiredState: %v", err)
	}

	evBus := bus.New(32)
	reg, err := registry.NewManager(ctx, stores, evBus)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	eng := reconcile.NewEngine(reg, stores, evBus, nil)

	// Start/Stop must fall back to defaultReconcileInterval instead of panicking in time.NewTicker.
	eng.Start(ctx)
	eng.Stop()
}
