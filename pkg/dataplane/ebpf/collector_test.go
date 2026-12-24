//go:build linux

package ebpf

import (
	"net/netip"
	"os"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestEmbeddedTrafficBPFSpec(t *testing.T) {
	spec, err := loadTraffic()
	if err != nil {
		t.Fatalf("loadTraffic spec: %v", err)
	}

	wantProgs := map[string]ciliumebpf.ProgramType{
		trafficProgShepherdTcIngress: ciliumebpf.SchedCLS,
		trafficProgShepherdTcEgress:  ciliumebpf.SchedCLS,
		trafficProgShepherdKfreeSkb:  ciliumebpf.RawTracepoint,
	}
	for name, wantType := range wantProgs {
		p, ok := spec.Programs[name]
		if !ok {
			t.Fatalf("embedded BPF ELF missing program %q", name)
		}
		if p.Type != wantType {
			t.Errorf("program %q type = %v, want %v", name, p.Type, wantType)
		}
	}

	for _, tcProg := range []string{trafficProgShepherdTcIngress, trafficProgShepherdTcEgress} {
		usesLoadBytes := false
		for _, ins := range spec.Programs[tcProg].Instructions {
			if ins.OpCode.JumpOp() == asm.Call && asm.BuiltinFunc(ins.Constant) == asm.FnSkbLoadBytes {
				usesLoadBytes = true
				break
			}
		}
		if !usesLoadBytes {
			t.Errorf("program %q should use bpf_skb_load_bytes for non-linear skb safety", tcProg)
		}
	}

	flowMap, ok := spec.Maps[trafficMapFlowStats]
	if !ok {
		t.Fatalf("embedded BPF ELF missing map %q", trafficMapFlowStats)
	}
	if flowMap.Type != ciliumebpf.LRUCPUHash {
		t.Errorf("flow_stats type = %v, want LRUCPUHash", flowMap.Type)
	}
	if flowMap.KeySize != 40 || flowMap.ValueSize != 24 {
		t.Errorf("flow_stats key/val size = (%d, %d), want (40, 24)", flowMap.KeySize, flowMap.ValueSize)
	}

	dropMap, ok := spec.Maps[trafficMapDropReasons]
	if !ok {
		t.Fatalf("embedded BPF ELF missing map %q", trafficMapDropReasons)
	}
	if dropMap.Type != ciliumebpf.PerCPUHash || dropMap.KeySize != 4 || dropMap.ValueSize != 8 {
		t.Errorf("drop_reasons spec = (type=%v key=%d val=%d), want (PerCPUHash, 4, 8)",
			dropMap.Type, dropMap.KeySize, dropMap.ValueSize)
	}
}

func TestAggregateFlowsIngressEgressPairing(t *testing.T) {
	ip4 := func(s string) [16]uint8 {
		var out [16]uint8
		a := netip.MustParseAddr(s).As4()
		copy(out[:4], a[:])
		return out
	}
	ip6 := func(s string) [16]uint8 {
		return netip.MustParseAddr(s).As16()
	}

	records := []rawFlowRecord{
		// IPv4 client 192.168.1.10:50000 -> 142.250.72.14:443 (ingress on LAN = client TX)
		{
			key: trafficFlowKey{
				SrcIp: ip4("192.168.1.10"), DstIp: ip4("142.250.72.14"),
				SrcPort: 50000, DstPort: 443, Family: 4, Proto: 6, Direction: 0,
			},
			bytes: 1200, packets: 10, lastSeenNs: 100,
		},
		// Reply 142.250.72.14:443 -> 192.168.1.10:50000 (egress on LAN = client RX)
		{
			key: trafficFlowKey{
				SrcIp: ip4("142.250.72.14"), DstIp: ip4("192.168.1.10"),
				SrcPort: 443, DstPort: 50000, Family: 4, Proto: 6, Direction: 1,
			},
			bytes: 9500, packets: 25, lastSeenNs: 200,
		},
		// IPv6 QUIC client 2001:db8::50:40000 <-> 2606:4700::1:443
		{
			key: trafficFlowKey{
				SrcIp: ip6("2001:db8::50"), DstIp: ip6("2606:4700::1"),
				SrcPort: 40000, DstPort: 443, Family: 6, Proto: 17, Direction: 0,
			},
			bytes: 800, packets: 4, lastSeenNs: 300,
		},
		{
			key: trafficFlowKey{
				SrcIp: ip6("2606:4700::1"), DstIp: ip6("2001:db8::50"),
				SrcPort: 443, DstPort: 40000, Family: 6, Proto: 17, Direction: 1,
			},
			bytes: 4400, packets: 12, lastSeenNs: 350,
		},
	}

	flows := aggregateFlows(records)
	if len(flows) != 2 {
		t.Fatalf("paired flows = %d, want 2: %+v", len(flows), flows)
	}

	bySrc := make(map[string]FlowEntry, len(flows))
	for _, f := range flows {
		bySrc[f.SrcIP] = f
	}

	v4, ok := bySrc["192.168.1.10"]
	if !ok {
		t.Fatalf("missing paired IPv4 flow: %+v", flows)
	}
	if v4.DstIP != "142.250.72.14" || v4.DstPort != 443 || v4.TxBytes != 1200 || v4.RxBytes != 9500 || v4.LastSeenNs != 200 {
		t.Errorf("unexpected IPv4 paired flow: %+v", v4)
	}

	v6, ok := bySrc["2001:db8::50"]
	if !ok {
		t.Fatalf("missing paired IPv6 flow: %+v", flows)
	}
	if v6.DstIP != "2606:4700::1" || v6.Protocol != 17 || v6.TxBytes != 800 || v6.RxBytes != 4400 || v6.LastSeenNs != 350 {
		t.Errorf("unexpected IPv6 paired flow: %+v", v6)
	}
}

func TestKernelBTFDropReasonNames(t *testing.T) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("kernel BTF not present on this host")
	}
	names := loadDropReasonNames()
	if len(names) == 0 {
		t.Fatal("expected non-empty skb_drop_reason map from /sys/kernel/btf/vmlinux")
	}
	found := map[string]bool{}
	for _, name := range names {
		found[name] = true
	}
	for _, want := range []string{"no_socket", "netfilter_drop", "not_specified"} {
		if !found[want] {
			t.Errorf("missing expected kernel drop reason %q (loaded %d entries)", want, len(names))
		}
	}
}

func TestSetInterfacesUpdatesAndClearsLastError(t *testing.T) {
	c := NewCollector(Options{})
	c.started = true
	c.objs = &trafficObjects{}

	if err := c.SetInterfaces([]string{"shepherd-nonexistent-if99"}); err == nil {
		t.Fatal("expected error attaching nonexistent interface")
	}
	if st := c.Status(); st.Error == "" {
		t.Fatal("expected Status().Error to be set after SetInterfaces error")
	}

	if err := c.SetInterfaces(nil); err != nil {
		t.Fatalf("SetInterfaces(nil) unexpected error: %v", err)
	}
	if st := c.Status(); st.Error != "" {
		t.Fatalf("expected Status().Error cleared after successful SetInterfaces, got %q", st.Error)
	}
}
