/* SPDX-License-Identifier: GPL-2.0 */
/* Types shared by the TCX program and the Go loader (bpf2go -type). */
#ifndef SERPENT_H
#define SERPENT_H

#include <linux/types.h>

/* event.kind */
enum event_kind {
	EVENT_TCP_SYN = 1,   /* TCP SYN without ACK: a new connection attempt */
	EVENT_UDP_NEW = 2,   /* first UDP packet of a (source, port) tuple in the window */
};

/* iface_cfg value flags */
enum iface_flag {
	IFACE_L3 = 1,        /* device has no Ethernet header (raw IP, WireGuard, tun) */
};

/* counters index */
enum counter {
	CTR_PACKETS = 0,
	CTR_IPV4,
	CTR_IPV6,
	CTR_OTHER,           /* not IPv4 or IPv6 (ARP, LLDP, ...) */
	CTR_FRAGMENTS,       /* non-first fragments: no ports */
	CTR_PARSE_ERRORS,    /* truncated or malformed headers */
	CTR_EVENTS,          /* records written to the ring buffer */
	CTR_RINGBUF_DROPS,   /* ring buffer full */
	CTR_RATE_LIMITED,    /* dropped by the per-source rate limit */
	CTR_GLOBAL_CAPPED,   /* dropped by the global event cap */
	CTR_MAX,
};

struct event {
	__u64 ts_ns;         /* bpf_ktime_get_ns() */
	__u32 ifindex;
	__u8 kind;           /* enum event_kind */
	__u8 family;         /* 4 or 6 */
	__u8 proto;          /* IPPROTO_TCP or IPPROTO_UDP */
	__u8 tcp_flags;
	__u16 sport;
	__u16 dport;
	__u8 saddr[16];      /* IPv4 in the first 4 bytes */
	__u8 daddr[16];
};

struct src_key {
	__u8 family;
	__u8 pad[3];
	__u8 addr[16];
};

struct tuple_key {
	__u8 family;
	__u8 proto;
	__u16 dport;
	__u8 addr[16];
};

struct rate_state {
	__u64 last_ns;
	__u64 tokens;        /* scaled by RATE_SCALE */
};

struct global_state {
	__u64 window_start_ns;
	__u64 count;
};

#endif
