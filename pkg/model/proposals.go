package model

import (
	"encoding/json"
	"time"
)

// Proposal kinds supported by the background reconciliation engine.
const (
	ProposalUpsertDevice     = "upsert_device"
	ProposalDeleteDevice     = "delete_device"
	ProposalUpsertDNSRecord  = "upsert_dns_record"
	ProposalDeleteDNSRecord  = "delete_dns_record"
	ProposalAddUserRule      = "add_user_rule"
	ProposalRemoveUserRule   = "remove_user_rule"
	ProposalUpsertGroup      = "upsert_group"
	ProposalDeleteGroup      = "delete_group"
	ProposalUpsertNetwork    = "upsert_network"
	ProposalDeleteNetwork    = "delete_network"
	ProposalUpsertInfraNode  = "upsert_infra_node"
	ProposalDeleteInfraNode  = "delete_infra_node"
	ProposalUpsertDeviceLink = "upsert_device_link"
	ProposalDeleteDeviceLink = "delete_device_link"
)

// Proposal lifecycle statuses.
const (
	ProposalStatusPending    = "pending"
	ProposalStatusValidated  = "validated"
	ProposalStatusInvalid    = "invalid"
	ProposalStatusConflicted = "conflicted"
	ProposalStatusApplied    = "applied"
	ProposalStatusRejected   = "rejected"
	ProposalStatusSuperseded = "superseded"
)

// Reconcile policy actions.
const (
	ReconcileActionRequireApproval = "require_approval"
	ReconcileActionAutoApply       = "auto_apply"
)

// Data flag reasons & statuses for curator review.
const (
	FlagReasonOutdated          = "outdated"
	FlagReasonPossiblyIncorrect = "possibly_incorrect"
	FlagReasonStale             = "stale"
	FlagReasonDuplicate         = "duplicate"
	FlagReasonMissingMetadata   = "missing_metadata"

	FlagStatusOpen      = "open"
	FlagStatusInReview  = "in_review"
	FlagStatusResolved  = "resolved"
	FlagStatusDismissed = "dismissed"
)

// ReconcileConfig controls the background reconciliation engine's validation & auto-apply policy.
type ReconcileConfig struct {
	Enabled                bool              `json:"enabled" yaml:"enabled"`
	IntervalSec            int               `json:"interval_sec" yaml:"interval_sec"`
	DefaultAction          string            `json:"default_action" yaml:"default_action"` // require_approval, auto_apply
	MinAutoApplyConfidence float64           `json:"min_auto_apply_confidence" yaml:"min_auto_apply_confidence"`
	KindPolicies           map[string]string `json:"kind_policies" yaml:"kind_policies"` // kind -> require_approval | auto_apply
}

// Proposal represents a non-confirmed suggested edit or addition submitted by an agent.
type Proposal struct {
	ID                string          `json:"id"`
	Kind              string          `json:"kind"`
	TargetKey         string          `json:"target_key"`
	Payload           json.RawMessage `json:"payload"`
	Summary           string          `json:"summary"`
	Rationale         string          `json:"rationale,omitempty"`
	Confidence        float64         `json:"confidence"`
	ProposedBy        string          `json:"proposed_by"`
	FlagID            string          `json:"flag_id,omitempty"`
	Status            string          `json:"status"`
	ValidationErrors  []string        `json:"validation_errors,omitempty"`
	ConflictsWith     []string        `json:"conflicts_with,omitempty"`
	DiffSummary       string          `json:"diff_summary,omitempty"`
	AppliedRevisionID int64           `json:"applied_revision_id,omitempty"`
	ReviewedBy        string          `json:"reviewed_by,omitempty"`
	ReviewNote        string          `json:"review_note,omitempty"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	ReconciledAt      *time.Time      `json:"reconciled_at,omitempty"`
	ResolvedAt        *time.Time      `json:"resolved_at,omitempty"`
}

// IsActive reports whether a proposal is still pending reconciliation or review.
func (p Proposal) IsActive() bool {
	switch p.Status {
	case ProposalStatusPending, ProposalStatusValidated, ProposalStatusInvalid, ProposalStatusConflicted:
		return true
	default:
		return false
	}
}

// DataFlag marks existing registry data as outdated or possibly incorrect for curator agents to review and revise.
type DataFlag struct {
	ID               string     `json:"id"`
	TargetKind       string     `json:"target_kind"` // device, network, dns_record, group, infra_node, device_link, dns_config
	TargetID         string     `json:"target_id"`
	Field            string     `json:"field,omitempty"`
	Reason           string     `json:"reason"` // outdated, possibly_incorrect, stale, duplicate, missing_metadata
	Note             string     `json:"note"`
	ReportedBy       string     `json:"reported_by"`
	Status           string     `json:"status"` // open, in_review, resolved, dismissed
	LinkedProposalID string     `json:"linked_proposal_id,omitempty"`
	ResolvedBy       string     `json:"resolved_by,omitempty"`
	ResolutionNote   string     `json:"resolution_note,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	ResolvedAt       *time.Time `json:"resolved_at,omitempty"`
}
