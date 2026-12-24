//go:build !linux

package ebpf

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

var errUnsupportedPlatform = errors.New("ebpf collector requires linux")

// Options configures the eBPF TCX traffic & kernel drop collector.
type Options struct {
	IdleTTL time.Duration
	Logger  *slog.Logger
}

// FlowEntry is a bidirectional flow aggregated from TCX ingress + egress per-CPU maps.
// SrcIP/SrcPort is the LAN-side client endpoint; DstIP/DstPort is the remote endpoint.
type FlowEntry struct {
	Family     uint8
	Protocol   uint8
	SrcIP      string
	SrcPort    uint16
	DstIP      string
	DstPort    uint16
	RxBytes    uint64
	TxBytes    uint64
	RxPackets  uint64
	TxPackets  uint64
	LastSeenNs uint64
}

// DropStat is a cumulative kernel skb drop counter grouped by enum skb_drop_reason.
type DropStat struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
}

// Status reports live attachment state of the eBPF collector.
type Status struct {
	Active          bool     `json:"active"`
	Interfaces      []string `json:"interfaces"`
	DropTraceActive bool     `json:"drop_trace_active"`
	Error           string   `json:"error,omitempty"`
}

// Collector is a safe no-op stub on non-Linux platforms.
type Collector struct {
	logger *slog.Logger
}

// NewCollector creates an inactive Collector stub on non-Linux platforms.
func NewCollector(opts Options) *Collector {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Collector{logger: opts.Logger}
}

// Start reports that eBPF collection is unavailable on non-Linux platforms.
func (c *Collector) Start(_ context.Context, _ []string) error {
	return errUnsupportedPlatform
}

// SetInterfaces is a no-op on non-Linux platforms.
func (c *Collector) SetInterfaces(_ []string) error {
	return nil
}

// Status reports inactive eBPF collector status on non-Linux platforms.
func (c *Collector) Status() Status {
	return Status{
		Active:          false,
		Interfaces:      []string{},
		DropTraceActive: false,
		Error:           errUnsupportedPlatform.Error(),
	}
}

// ReadFlows returns no flows on non-Linux platforms.
func (c *Collector) ReadFlows(ctx context.Context) ([]FlowEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}

// ReadDrops returns no drop stats on non-Linux platforms.
func (c *Collector) ReadDrops(ctx context.Context) ([]DropStat, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}

// Close is a no-op on non-Linux platforms.
func (c *Collector) Close() error {
	return nil
}
