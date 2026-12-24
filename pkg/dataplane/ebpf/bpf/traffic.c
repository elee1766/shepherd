//go:build ignore

#include "shepherd_bpf.h"

char __license[] SEC("license") = "Dual MIT/GPL";

struct flow_key {
	__u8  src_ip[16];
	__u8  dst_ip[16];
	__u16 src_port;
	__u16 dst_port;
	__u8  family;    /* 4 or 6 */
	__u8  proto;     /* IANA protocol number */
	__u8  direction; /* 0 = ingress (LAN -> router), 1 = egress (router -> LAN) */
	__u8  _pad;
};

struct flow_val {
	__u64 bytes;
	__u64 packets;
	__u64 last_seen_ns;
};

/* Force BTF emission for bpf2go -type generation. */
const struct flow_key *unused_flow_key __attribute__((unused));
const struct flow_val *unused_flow_val __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flow_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} drop_reasons SEC(".maps");

static __always_inline int account_packet(struct __sk_buff *skb, __u8 direction) {
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return TC_ACT_UNSPEC;
	}

	__u16 h_proto = bpf_ntohs(eth->h_proto);
	void *l3 = (void *)(eth + 1);

	/* Strip up to two 802.1Q / 802.1AD VLAN tags. */
	#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD) {
			break;
		}
		struct vlan_hdr *vh = l3;
		if ((void *)(vh + 1) > data_end) {
			return TC_ACT_UNSPEC;
		}
		h_proto = bpf_ntohs(vh->h_vlan_encapsulated_proto);
		l3 = (void *)(vh + 1);
	}

	struct flow_key key = {};
	key.direction = direction;

	void *l4 = 0;
	__u8 parse_ports = 1;
	if (h_proto == ETH_P_IP) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > data_end) {
			return TC_ACT_UNSPEC;
		}
		__u32 ihl = ip->ihl;
		if (ihl < 5) {
			return TC_ACT_UNSPEC;
		}
		__u32 ip_hdr_len = ihl * 4;
		if (l3 + ip_hdr_len > data_end) {
			return TC_ACT_UNSPEC;
		}
		key.family = 4;
		key.proto = ip->protocol;
		__builtin_memcpy(key.src_ip, &ip->saddr, 4);
		__builtin_memcpy(key.dst_ip, &ip->daddr, 4);
		if ((bpf_ntohs(ip->frag_off) & 0x1fff) != 0) {
			parse_ports = 0;
		}
		l4 = l3 + ip_hdr_len;
	} else if (h_proto == ETH_P_IPV6) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end) {
			return TC_ACT_UNSPEC;
		}
		key.family = 6;
		key.proto = ip6->nexthdr;
		__builtin_memcpy(key.src_ip, ip6->saddr, 16);
		__builtin_memcpy(key.dst_ip, ip6->daddr, 16);
		l4 = (void *)(ip6 + 1);
	} else {
		return TC_ACT_UNSPEC;
	}

	if (parse_ports && (key.proto == IPPROTO_TCP || key.proto == IPPROTO_UDP)) {
		struct l4_ports *ports = l4;
		if ((void *)(ports + 1) <= data_end) {
			key.src_port = bpf_ntohs(ports->source);
			key.dst_port = bpf_ntohs(ports->dest);
		}
	}

	__u64 now = bpf_ktime_get_ns();
	__u64 pkt_len = (__u64)skb->len;

	struct flow_val *val = bpf_map_lookup_elem(&flow_stats, &key);
	if (val) {
		val->bytes += pkt_len;
		val->packets += 1;
		val->last_seen_ns = now;
	} else {
		struct flow_val init = {
			.bytes = pkt_len,
			.packets = 1,
			.last_seen_ns = now,
		};
		bpf_map_update_elem(&flow_stats, &key, &init, BPF_ANY);
	}

	return TC_ACT_UNSPEC;
}

SEC("tc")
int shepherd_tc_ingress(struct __sk_buff *skb) {
	return account_packet(skb, 0);
}

SEC("tc")
int shepherd_tc_egress(struct __sk_buff *skb) {
	return account_packet(skb, 1);
}

SEC("raw_tp/kfree_skb")
int shepherd_kfree_skb(struct bpf_raw_tracepoint_args *ctx) {
	/* trace_kfree_skb_reason(skb, location, reason): arg 2 is enum skb_drop_reason.
	 * 0 = SKB_NOT_DROPPED_YET, 1 = SKB_CONSUMED (normal packet free). */
	__u32 reason = (__u32)ctx->args[2];
	if (reason <= 1) {
		return 0;
	}

	__u64 *cnt = bpf_map_lookup_elem(&drop_reasons, &reason);
	if (cnt) {
		*cnt += 1;
	} else {
		__u64 one = 1;
		bpf_map_update_elem(&drop_reasons, &reason, &one, BPF_ANY);
	}
	return 0;
}
