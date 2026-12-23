package bus

import (
	"sync"
	"sync/atomic"
	"time"
)

// EventType identifies a domain event emitted within Shepherd.
type EventType string

const (
	EventConfigApplied         EventType = "config.applied"
	EventConfigRolledBack      EventType = "config.rolled_back"
	EventDeviceUpserted        EventType = "device.upserted"
	EventDeviceDeleted         EventType = "device.deleted"
	EventDeviceGroupChanged    EventType = "device.group_changed"
	EventDeviceDiscovered      EventType = "device.discovered"
	EventDevicePresenceChanged EventType = "device.presence_changed"
	EventLeaseAcquired         EventType = "lease.acquired"
	EventLeaseRenewed          EventType = "lease.renewed"
	EventLeaseReleased         EventType = "lease.released"
	EventLeaseExpired          EventType = "lease.expired"
	EventPrefixChanged         EventType = "network.prefix_changed"
	EventDNSQuery              EventType = "dns.query"
	EventDNSBlocklistReloaded  EventType = "dns.blocklist_reloaded"
	EventDNSUpstreamHealth     EventType = "dns.upstream_health"
	EventDNSPauseChanged       EventType = "dns.pause_changed"
	EventTrafficSampled        EventType = "monitor.traffic_sampled"
	EventWANHealth             EventType = "monitor.wan_health"
	EventTopologyUpdated       EventType = "topology.updated"
	EventAlertTriggered        EventType = "alert.triggered"
	EventAlertResolved         EventType = "alert.resolved"
	EventProposalCreated       EventType = "proposal.created"
	EventProposalUpdated       EventType = "proposal.updated"
	EventProposalApplied       EventType = "proposal.applied"
	EventFlagCreated           EventType = "flag.created"
	EventFlagUpdated           EventType = "flag.updated"
)

// Event is an immutable envelope published on the internal bus.
type Event struct {
	Type      EventType `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload,omitempty"`
}

type subscriber struct {
	id      uint64
	ch      chan Event
	filters map[EventType]struct{} // empty means all events
}

// Bus is a thread-safe, non-blocking pub/sub event bus.
// Slow subscribers drop events rather than blocking hot dataplane publishers.
type Bus struct {
	mu      sync.RWMutex
	subs    map[uint64]*subscriber
	nextID  atomic.Uint64
	dropped atomic.Uint64
	bufSize int
}

// New creates a Bus with the specified per-subscriber channel buffer size.
func New(bufferSize int) *Bus {
	if bufferSize <= 0 {
		bufferSize = 256
	}
	return &Bus{
		subs:    make(map[uint64]*subscriber),
		bufSize: bufferSize,
	}
}

// Subscribe registers a listener for the given event types (or all events if none specified).
// The returned unsubscribe function closes the channel and removes the subscriber.
func (b *Bus) Subscribe(types ...EventType) (<-chan Event, func()) {
	id := b.nextID.Add(1)
	var filters map[EventType]struct{}
	if len(types) > 0 {
		filters = make(map[EventType]struct{}, len(types))
		for _, t := range types {
			filters[t] = struct{}{}
		}
	}
	sub := &subscriber{
		id:      id,
		ch:      make(chan Event, b.bufSize),
		filters: filters,
	}

	b.mu.Lock()
	b.subs[id] = sub
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if s, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(s.ch)
			}
			b.mu.Unlock()
		})
	}
	return sub.ch, unsub
}

// Publish dispatches an event to all matching subscribers without blocking.
func (b *Bus) Publish(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, sub := range b.subs {
		if len(sub.filters) > 0 {
			if _, ok := sub.filters[ev.Type]; !ok {
				continue
			}
		}
		select {
		case sub.ch <- ev:
		default:
			b.dropped.Add(1)
		}
	}
}

// Dropped returns the total number of events dropped due to full subscriber buffers.
func (b *Bus) Dropped() uint64 {
	return b.dropped.Load()
}
