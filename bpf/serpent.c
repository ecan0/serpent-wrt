// SPDX-License-Identifier: GPL-2.0
//
// serpent TCX ingress sensor.
//
// The program never drops or changes a packet: it always returns TCX_NEXT.
// It reports new inbound connection attempts to userspace through a ring
// buffer: each TCP SYN (without ACK), and the first UDP packet of a
// (source, port) tuple in a time window. A rate limit for each source and a
// global cap bound the event rate. Per-CPU counters record everything else.
//
// The program reads no kernel structures, so it needs no BTF and no CO-RE.
// Headers are read with bpf_skb_load_bytes, which also works for packets
// whose headers are not in the linear part of the skb.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "serpent.h"

#define TCX_NEXT -1

#define ETH_P_8021Q_ 0x8100
#define ETH_P_8021AD_ 0x88A8

#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_ACK 0x10

#define RATE_SCALE 1000ULL  /* tokens are counted in thousandths of an event */
#define NSEC_PER_SEC 1000000000ULL

/* Set by the loader before load (bpf2go variables). */
const volatile __u64 rate_per_src = 50;        /* events per second per source */
const volatile __u64 burst_per_src = 100;      /* bucket size per source */
const volatile __u64 global_per_sec = 5000;    /* events per second per CPU */
const volatile __u64 udp_window_ns = 60ULL * NSEC_PER_SEC;

/* Keeps struct event in BTF so bpf2go can generate the Go type. */
const struct event *unused_event __attribute__((unused));

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, CTR_MAX);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

/* ifindex -> enum iface_flag. Written by the loader at attach time. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u32);
} iface_cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct src_key);
	__type(value, struct rate_state);
} src_rate SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct tuple_key);
	__type(value, __u64);
} udp_seen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct global_state);
} global_rate SEC(".maps");

struct vlan_hdr_ {
	__be16 tci;
	__be16 proto;
};

struct ipv6_opt_hdr_ {
	__u8 nexthdr;
	__u8 hdrlen;
};

struct ipv6_frag_hdr_ {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off;
	__be32 identification;
};

static __always_inline void bump(__u32 idx)
{
	__u64 *v = bpf_map_lookup_elem(&counters, &idx);

	if (v)
		*v += 1;
}

/* Token bucket for each source. Returns 1 when an event may be sent. */
static __always_inline int source_allowed(struct src_key *key, __u64 now)
{
	__u64 cap = burst_per_src * RATE_SCALE;
	struct rate_state *st = bpf_map_lookup_elem(&src_rate, key);

	if (!st) {
		struct rate_state init = {
			.last_ns = now,
			.tokens = cap - RATE_SCALE,
		};

		bpf_map_update_elem(&src_rate, key, &init, BPF_ANY);
		return 1;
	}

	__u64 elapsed = now - st->last_ns;
	__u64 tokens = st->tokens + elapsed * rate_per_src * RATE_SCALE / NSEC_PER_SEC;

	if (elapsed > 3600 * NSEC_PER_SEC || tokens > cap)
		tokens = cap;
	st->last_ns = now;
	if (tokens < RATE_SCALE) {
		st->tokens = tokens;
		return 0;
	}
	st->tokens = tokens - RATE_SCALE;
	return 1;
}

/* Fixed one-second window for each CPU. Returns 1 when an event may be sent. */
static __always_inline int global_allowed(__u64 now)
{
	__u32 zero = 0;
	struct global_state *g = bpf_map_lookup_elem(&global_rate, &zero);

	if (!g)
		return 0;
	if (now - g->window_start_ns >= NSEC_PER_SEC) {
		g->window_start_ns = now;
		g->count = 0;
	}
	if (g->count >= global_per_sec)
		return 0;
	g->count++;
	return 1;
}

/* Returns 1 for the first packet of a UDP (source, port) tuple in the window. */
static __always_inline int udp_is_new(struct event *ev, __u64 now)
{
	struct tuple_key key = {
		.family = ev->family,
		.proto = IPPROTO_UDP,
		.dport = ev->dport,
	};
	__u64 *last;

	__builtin_memcpy(key.addr, ev->saddr, sizeof(key.addr));
	last = bpf_map_lookup_elem(&udp_seen, &key);
	if (last && now - *last < udp_window_ns)
		return 0;
	bpf_map_update_elem(&udp_seen, &key, &now, BPF_ANY);
	return 1;
}

SEC("tcx/ingress")
int serpent_ingress(struct __sk_buff *skb)
{
	struct event ev = {};
	__u32 ifindex = skb->ifindex;
	__u32 *iflags;
	__u32 off = 0;
	__be16 proto;
	__u8 l4;

	bump(CTR_PACKETS);

	iflags = bpf_map_lookup_elem(&iface_cfg, &ifindex);
	if (iflags && (*iflags & IFACE_L3)) {
		proto = skb->protocol;
	} else {
		struct ethhdr eth;

		if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth))) {
			bump(CTR_PARSE_ERRORS);
			return TCX_NEXT;
		}
		proto = eth.h_proto;
		off = sizeof(eth);

#pragma unroll
		for (int i = 0; i < 2; i++) {
			struct vlan_hdr_ vh;

			if (proto != bpf_htons(ETH_P_8021Q_) && proto != bpf_htons(ETH_P_8021AD_))
				break;
			if (bpf_skb_load_bytes(skb, off, &vh, sizeof(vh))) {
				bump(CTR_PARSE_ERRORS);
				return TCX_NEXT;
			}
			proto = vh.proto;
			off += sizeof(vh);
		}
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr ip;

		if (bpf_skb_load_bytes(skb, off, &ip, sizeof(ip)) || ip.version != 4 || ip.ihl < 5) {
			bump(CTR_PARSE_ERRORS);
			return TCX_NEXT;
		}
		bump(CTR_IPV4);
		if (ip.frag_off & bpf_htons(0x1fff)) {
			bump(CTR_FRAGMENTS);
			return TCX_NEXT;
		}
		ev.family = 4;
		__builtin_memcpy(ev.saddr, &ip.saddr, 4);
		__builtin_memcpy(ev.daddr, &ip.daddr, 4);
		l4 = ip.protocol;
		off += ip.ihl * 4;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6;

		if (bpf_skb_load_bytes(skb, off, &ip6, sizeof(ip6)) || ip6.version != 6) {
			bump(CTR_PARSE_ERRORS);
			return TCX_NEXT;
		}
		bump(CTR_IPV6);
		ev.family = 6;
		__builtin_memcpy(ev.saddr, &ip6.saddr, 16);
		__builtin_memcpy(ev.daddr, &ip6.daddr, 16);
		l4 = ip6.nexthdr;
		off += sizeof(ip6);

		/* Walk up to four extension headers. */
#pragma unroll
		for (int i = 0; i < 4; i++) {
			if (l4 == IPPROTO_HOPOPTS || l4 == IPPROTO_ROUTING || l4 == IPPROTO_DSTOPTS) {
				struct ipv6_opt_hdr_ oh;

				if (bpf_skb_load_bytes(skb, off, &oh, sizeof(oh))) {
					bump(CTR_PARSE_ERRORS);
					return TCX_NEXT;
				}
				l4 = oh.nexthdr;
				off += (oh.hdrlen + 1) * 8;
			} else if (l4 == IPPROTO_FRAGMENT) {
				struct ipv6_frag_hdr_ fh;

				if (bpf_skb_load_bytes(skb, off, &fh, sizeof(fh))) {
					bump(CTR_PARSE_ERRORS);
					return TCX_NEXT;
				}
				if (fh.frag_off & bpf_htons(0xfff8)) {
					bump(CTR_FRAGMENTS);
					return TCX_NEXT;
				}
				l4 = fh.nexthdr;
				off += sizeof(fh);
			} else {
				break;
			}
		}
	} else {
		bump(CTR_OTHER);
		return TCX_NEXT;
	}

	__u64 now = bpf_ktime_get_ns();

	if (l4 == IPPROTO_TCP) {
		__u8 hdr[14];

		/* Ports are bytes 0-3, flags are byte 13. */
		if (bpf_skb_load_bytes(skb, off, hdr, sizeof(hdr))) {
			bump(CTR_PARSE_ERRORS);
			return TCX_NEXT;
		}
		if (!(hdr[13] & TCP_FLAG_SYN) || (hdr[13] & TCP_FLAG_ACK))
			return TCX_NEXT;
		ev.kind = EVENT_TCP_SYN;
		ev.tcp_flags = hdr[13];
		ev.sport = (hdr[0] << 8) | hdr[1];
		ev.dport = (hdr[2] << 8) | hdr[3];
	} else if (l4 == IPPROTO_UDP) {
		__u8 ports[4];

		if (bpf_skb_load_bytes(skb, off, ports, sizeof(ports))) {
			bump(CTR_PARSE_ERRORS);
			return TCX_NEXT;
		}
		ev.sport = (ports[0] << 8) | ports[1];
		ev.dport = (ports[2] << 8) | ports[3];
		if (!udp_is_new(&ev, now))
			return TCX_NEXT;
		ev.kind = EVENT_UDP_NEW;
	} else {
		return TCX_NEXT;
	}
	ev.proto = l4;

	struct src_key sk = { .family = ev.family };

	__builtin_memcpy(sk.addr, ev.saddr, sizeof(sk.addr));
	if (!source_allowed(&sk, now)) {
		bump(CTR_RATE_LIMITED);
		return TCX_NEXT;
	}
	if (!global_allowed(now)) {
		bump(CTR_GLOBAL_CAPPED);
		return TCX_NEXT;
	}

	ev.ts_ns = now;
	ev.ifindex = ifindex;
	if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0)) {
		bump(CTR_RINGBUF_DROPS);
		return TCX_NEXT;
	}
	bump(CTR_EVENTS);
	return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
