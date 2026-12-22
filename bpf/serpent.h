/* SPDX-License-Identifier: GPL-2.0 */
/* Types shared by the TCX program and the Go loader (bpf2go -type). */
#ifndef SERPENT_H
#define SERPENT_H

#include <linux/types.h>

/* event.kind */
enum event_kind {
	EVENT_TCP_SYN = 1,   /* TCP SYN without ACK: a new connection attempt */
	EVENT_UDP_NEW = 2,   /* first UDP packet of a (source, port) tuple in the window */
	EVENT_FEED = 3,      /* other packet to or from a feed entry, once per tuple and window */
	EVENT_TCP_PROBE = 4, /* TCP packet with no SYN, ACK or RST, or a tiny first fragment (scan probe, WAN only) */
};

/* event.direction */
enum direction {
	DIR_INBOUND = 0,     /* received on a WAN device */
	DIR_OUTBOUND = 1,    /* received on a LAN device, going out */
};

/* iface_cfg value flags */
enum iface_flag {
	IFACE_L3 = 1,        /* device has no Ethernet header (raw IP, WireGuard, tun) */
	IFACE_LAN = 2,       /* LAN device: only destination feed matches are reported */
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
	CTR_FEED_HITS,       /* packets whose source (WAN) or destination (LAN) is in a feed */
	/* Parse errors by failing check. CTR_PARSE_ERRORS counts all of them. */
	CTR_PARSE_ETH,       /* Ethernet header unreadable */
	CTR_PARSE_VLAN,      /* VLAN tag unreadable */
	CTR_PARSE_IP4,       /* IPv4 header unreadable, wrong version, or ihl < 5 */
	CTR_PARSE_IP6,       /* IPv6 header unreadable or wrong version */
	CTR_PARSE_EXT,       /* IPv6 extension header unreadable */
	CTR_PARSE_FRAG,      /* IPv6 fragment header unreadable */
	CTR_PARSE_TCP,       /* TCP header unreadable and not a tiny first fragment */
	CTR_PARSE_UDP,       /* UDP header unreadable */
	CTR_DIAG_SENT,       /* parse_diag records sent by this CPU (capped at DIAG_LIMIT) */
	CTR_MAX,
};

#define DIAG_BYTES 64        /* leading frame bytes copied into a parse_diag record */
#define DIAG_LIMIT 20        /* parse_diag records per CPU and program load */

/* One parse error sample: the frame header bytes, for the cause of a parse error. */
struct parse_diag {
	__u64 ts_ns;         /* bpf_ktime_get_ns() */
	__u32 ifindex;
	__u32 site;          /* counter index of the failed check (CTR_PARSE_*) */
	__u32 pkt_len;       /* skb->len */
	__u32 len;           /* bytes copied into data; 0 when no copy succeeded */
	__u8 data[DIAG_BYTES];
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
	__u32 feed_mask;     /* bit n set: the feed address is in feed n */
	__u8 direction;      /* enum direction */
	__u8 tcp_hlen;       /* TCP header length in bytes, 0 when not read */
	__u8 tcp_opt0;       /* first TCP option kind of a SYN, 0 when none */
	__u8 pad;
	__u16 tcp_window;    /* TCP window, host order */
	__u8 pad2[2];
};

struct lpm_v4_key {
	__u32 prefixlen;
	__u8 addr[4];
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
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
