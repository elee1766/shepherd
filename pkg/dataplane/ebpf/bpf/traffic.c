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
	__u32 off = 0;

	struct ethhdr eth = {};
	if (bpf_skb_load_bytes(skb, off, &eth, sizeof(eth)) < 0) {
		return TC_ACT_UNSPEC;
	}
	__u16 h_proto = bpf_ntohs(eth.h_proto);
	off += sizeof(eth);

	/* Strip up to two 802.1Q / 802.1AD VLAN tags. */
	#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (h_proto != ETH_P_8021Q && h_proto != ETH_P_8021AD) {
			break;
		}
		struct vlan_hdr vh = {};
		if (bpf_skb_load_bytes(skb, off, &vh, sizeof(vh)) < 0) {
			return TC_ACT_UNSPEC;
		}
		h_proto = bpf_ntohs(vh.h_vlan_encapsulated_proto);
		off += sizeof(vh);
	}

	struct flow_key key = {};
	key.direction = direction;

	__u8 parse_ports = 1;
	if (h_proto == ETH_P_IP) {
		struct iphdr ip = {};
		if (bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) < 0) {
			return TC_ACT_UNSPEC;
		}
		__u32 ihl = ip.ihl;
		if (ihl < 5) {
			return TC_ACT_UNSPEC;
		}
		__u32 ip_hdr_len = ihl * 4;
		if (off + ip_hdr_len > skb->len) {
			return TC_ACT_UNSPEC;
		}
		key.family = 4;
		key.proto = ip.protocol;
		__builtin_memcpy(key.src_ip, &ip.saddr, 4);
		__builtin_memcpy(key.dst_ip, &ip.daddr, 4);
		if ((bpf_ntohs(ip.frag_off) & 0x1fff) != 0) {
			parse_ports = 0;
		}
		off += ip_hdr_len;
	} else if (h_proto == ETH_P_IPV6) {
		struct ipv6hdr ip6 = {};
		if (bpf_skb_load_bytes(skb, off, &ip6, sizeof(ip6)) < 0) {
			return TC_ACT_UNSPEC;
		}
		key.family = 6;
		__u8 nexthdr = ip6.nexthdr;
		__builtin_memcpy(key.src_ip, ip6.saddr, 16);
		__builtin_memcpy(key.dst_ip, ip6.daddr, 16);
		off += sizeof(ip6);

		/* Walk up to 6 IPv6 extension headers so L4 ports are extracted cleanly. */
		#pragma unroll
		for (int i = 0; i < 6; i++) {
			if (nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING || nexthdr == IPPROTO_DSTOPTS) {
				struct ipv6_opt_hdr ext = {};
				if (bpf_skb_load_bytes(skb, off, &ext, sizeof(ext)) < 0) {
					parse_ports = 0;
					break;
				}
				nexthdr = ext.nexthdr;
				off += ((__u32)ext.hdrlen + 1) * 8;
			} else if (nexthdr == IPPROTO_FRAGMENT) {
				struct ipv6_frag_hdr frag = {};
				if (bpf_skb_load_bytes(skb, off, &frag, sizeof(frag)) < 0) {
					parse_ports = 0;
					break;
				}
				nexthdr = frag.nexthdr;
				off += sizeof(frag);
				/* Only initial fragment (offset == 0) carries L4 ports. */
				if ((bpf_ntohs(frag.frag_off) & 0xfff8) != 0) {
					parse_ports = 0;
					break;
				}
			} else if (nexthdr == IPPROTO_AH) {
				struct ipv6_opt_hdr ah = {};
				if (bpf_skb_load_bytes(skb, off, &ah, sizeof(ah)) < 0) {
					parse_ports = 0;
					break;
				}
				nexthdr = ah.nexthdr;
				off += ((__u32)ah.hdrlen + 2) * 4;
			} else {
				break;
			}
		}
		key.proto = nexthdr;
	} else {
		return TC_ACT_UNSPEC;
	}

	if (parse_ports && (key.proto == IPPROTO_TCP || key.proto == IPPROTO_UDP)) {
		struct l4_ports ports = {};
		if (bpf_skb_load_bytes(skb, off, &ports, sizeof(ports)) == 0) {
			key.src_port = bpf_ntohs(ports.source);
			key.dst_port = bpf_ntohs(ports.dest);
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
