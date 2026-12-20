# Architecture

Status: design for `v1.0.0`. Parts of this design can change during development.

serpent is a low-resource intrusion detection sensor for OpenWrt. An eBPF
program on TCX ingress sees packets before the firewall. A Go daemon turns the
kernel records into detections and sends them to local logs, syslog, and status
interfaces.

## Scope

- **Inbound detection:** external port scans, brute-force attempts, and sources
  in threat feeds. IPv4 and IPv6.
- **Outbound detection:** threat-feed matches only. A LAN host contacts a
  listed address.
- **Response:** detect-only by default. An optional block drops traffic from or
  to a listed address in the same TCX program, before the firewall. serpent
  creates no nftables table and does not change fw4.
- **Operations:** `luci-app-serpent` status and settings pages, `serpent doctor`,
  `serpent selftest`, `serpent audit`, and a read-only status object on ubus.
- **Resources:** a bounded daemon and bounded kernel maps. No packet capture, no
  payload inspection, and no database.

### Not In Scope

- Outbound behavior detection (fan-out, beaconing, outbound port scans).
- XDP, nftables, or fw4 rules of any kind.
- Remote administration.
- MISP, STIX/TAXII, and reputation API lookups.
- Machine-learning scores, a plugin framework, and a historical dashboard.

## Components

```mermaid
flowchart LR
    subgraph Kernel["Kernel (eBPF)"]
        WAN["WAN ingress hook<br/>TCX"]
        LAN["LAN ingress hook<br/>before NAT"]
        TRIE[("LPM trie<br/>feed CIDRs v4/v6")]
        SEEN[("LRU maps<br/>per-source state")]
        RB[("ring buffer<br/>compact events")]
        BLK[("block map<br/>LPM v4/v6 + expiry")]
        WAN --> TRIE
        LAN --> TRIE
        WAN --> SEEN
        WAN --> RB
        LAN --> RB
        WAN -->|drop if listed| BLK
        LAN -->|drop if listed| BLK
    end

    subgraph Daemon["serpent daemon (Go)"]
        SRC["Source<br/>eBPF loader + reader"]
        AN["Analyzer<br/>ext_scan, brute_force, feed_match"]
        POL["Policy<br/>suppression, dedup,<br/>summary per source + window"]
        SINKS["Sinks"]
        HEALTH["Health<br/>heartbeat + /status<br/>CGNAT notice"]
        INTEL["Intel<br/>local file + feed fetcher<br/>each feed off by default"]
    end

    subgraph Ops["Operator tools"]
        CLI["serpent doctor, selftest,<br/>audit, blocks"]
        UBUS["ubus status (rpcd)"]
        LUCI["luci-app-serpent<br/>status + settings"]
    end

    RB --> SRC --> AN --> POL --> SINKS
    INTEL -->|load CIDRs| TRIE
    INTEL --> AN
    SRC -.-> HEALTH
    SINKS -.-> HEALTH
    HEALTH --> UBUS --> LUCI
    CLI -.-> HEALTH

    SINKS --> LOG["JSON (ECS) log"]
    SINKS --> SYS["syslog<br/>optional SIEM"]
    SINKS --> PROM["Prometheus /metrics<br/>v1.1"]
    SINKS -->|"optional block, off by default<br/>never UDP-only sources"| BLK
```

### Interfaces

| Interface | Shape | Implementations |
| --- | --- | --- |
| Source | `Run(ctx, emit func(Observation)) error` and `Health()` | eBPF sensor; conntrack events (v1.1, for targets without eBPF) |
| Detector | `Check(Observation) *Detection` | `ext_scan`, `brute_force`, `feed_match` |
| Sink | `Handle(Event)` and `Health()` | JSON log, syslog, block map; Prometheus (v1.1); webhook and OTLP (v1.2) |
| Intel | `Lookup(ip) (Indicator, bool)` and `Entries()` | local file, feed fetcher |

The Analyzer is a pure function of observations and detector state. Its tests
need no kernel, bpffs, or network. `main` connects only the configured adapters.
An adapter that is not configured does not exist at runtime.

### Kernel And Userspace

- **Kernel:**
  - parses Ethernet, up to two VLAN tags, IPv4, IPv6, TCP, and UDP headers;
  - matches the source or destination against the feed LPM tries;
  - records first-seen `(source, port, protocol)` tuples in LRU maps;
  - writes one compact record for each TCP SYN without ACK, each TCP probe (no SYN,
    ACK, or RST), each tiny first fragment, each new UDP tuple, and each new feed
    tuple to a ring buffer, with a rate limit for each source and a global cap;
  - drops packets whose source (WAN) or destination (LAN) has an unexpired block entry.
- **Userspace:** detection windows, thresholds, dedup, summaries, enrichment, and counters.
- **No BTF needed.** The programs are packet programs. They read no kernel
  internals, so they ship precompiled, without CO-RE.
- **Build:** `cilium/ebpf` with `bpf2go`. clang runs only at build time. The eBPF
  object is embedded in a static Go binary with no cgo.
- **Attach:** TCX links only. Kernel 6.6 or later is necessary. There is no
  legacy tc fallback. TCX runs before tc filters and before the netfilter flow
  table, so serpent works with SQM and with software flow offload.
- **Hardware flow offload:** the first packets of each new flow (the handshake
  and the first replies) reach TCX. Packets of an established offloaded flow do
  not. Detection therefore uses new attempts, not byte or packet volume.

### Blocking

Blocking is off by default. When an operator enables it:

- **Policy in userspace, drop in the kernel.** The daemon writes a prefix (IPv4
  or IPv6) and an expiry time to the block map. The WAN program checks each
  source. The LAN program checks each destination.
- **Expiry in the kernel.** The program ignores an expired entry, also when the
  daemon is stopped. The daemon removes expired entries later.
- **Restart.** The block map is pinned in `/sys/fs/bpf/serpent`, so blocks stay
  after a daemon restart. The program links are not pinned. If the daemon stops,
  the programs detach and traffic flows normally (fail-open).
- **Safety rules:**
  - Never block a source that sent only UDP. Spoofed UDP must not make serpent
    block a resolver.
  - Never block the allowlist: LAN prefixes, router addresses, upstream DNS,
    NTP, the gateway, VPN endpoints, and configured exceptions. When the WAN
    address is in `100.64.0.0/10` (carrier-grade NAT), allow a VPN by its
    interface, not by the whole prefix.
  - Never drop ICMPv6 neighbor discovery or router messages.
  - Limit the number of active blocks.
  - `serpent blocks list`, `serpent blocks flush`, and `serpent blocks remove <prefix>`.
- **Visibility.** Blocks do not show in `nft list ruleset` or in the LuCI firewall
  pages. Each block and unblock makes an event. `/status` and the ubus status
  object show the active block count. `bpftool map dump` shows the map.

## Data

### Event (ECS Subset)

| Field | Example | Notes |
| --- | --- | --- |
| `@timestamp` | `2026-12-20T10:00:00.123Z` | RFC 3339 UTC |
| `event.kind` | `alert` or `event` | `event` for health and system events |
| `event.category` | `["network","intrusion_detection"]` | |
| `event.action` | `ext_scan` | detector or system action |
| `event.severity` | `3` | numeric |
| `rule.name` | `ext_scan` | |
| `network.direction` | `inbound` or `outbound` | |
| `network.transport` | `tcp` | |
| `source.ip`, `destination.ip`, `destination.port` | | |
| `threat.indicator.ip` | | feed matches only |
| `threat.indicator.provider` | `abuse.ch-feodo` | feed source tag |
| `threat.technique.id` | `T1595` | MITRE ATT&CK |
| `observer.type`, `observer.product`, `observer.version` | `ids`, `serpent`, `1.0.0` | |

serpent sends one summary for each source and time window, and an alert only
above a threshold. Example SIEM rules in `contrib/siem/` use these field names.
The daemon contains no SIEM-specific code.

### ATT&CK Mapping

| Detector | Technique |
| --- | --- |
| `ext_scan` | T1595 Active Scanning, T1046 Network Service Discovery |
| `brute_force` | T1110 Brute Force |
| `feed_match` inbound | T1595 (known scanner sources) |
| `feed_match` outbound | T1071 Application Layer Protocol (known C2 destinations) |

### Event Kinds

| Kind | Raised for (inbound unless noted) | Detectors |
| --- | --- | --- |
| `tcp_syn` | TCP SYN without ACK | `ext_scan`, `brute_force` |
| `udp_new` | first UDP packet of a (source, port) tuple in the window; replies from exempt source ports are skipped | `ext_scan` |
| `tcp_probe` | TCP packet with no SYN, ACK, or RST (NULL, FIN, Xmas), or a tiny first fragment (More Fragments set, fewer than 14 TCP bytes) | `ext_scan` |
| `feed` | packet to or from a feed entry, once per tuple and window (outbound: LAN destination) | `feed_match` |

`feed_match` counts every event whose source (WAN) or destination (LAN) is in a feed, whatever its kind. `brute_force` counts only `tcp_syn`: a probe is not a logon attempt.

### Configuration (UCI)

`/etc/config/serpent` is the source of truth.

- `main`: interfaces, detect or block mode, and log level.
- `block`: duration, active block cap, and allowlisted prefixes.
- `detector`: one section for each detector, with its thresholds.
- `feed`: one section for each source: URL, SHA-256 or signature, refresh
  interval, and license note. Each feed is off until the operator enables it.
- `sink`: one section for each output.

### Counters

`/status`, `serpent status`, and the ubus status object show these counters.
The Prometheus export comes in v1.1.

- `serpent_packets_total{hook}` and `serpent_events_total{hook}`
- `serpent_detections_total{detector}`
- `serpent_feed_entries{source}` and `serpent_feed_last_refresh_seconds{source}`
- `serpent_ringbuf_drops_total`
- `serpent_blocks_active` and `serpent_blocked_packets_total{hook}`
- `serpent_sensor_up` and `serpent_build_info`

### Memory use

The memory use of the daemon is the RSS value in `/proc/<pid>/status`. It is
the memory that the process holds in RAM. It has two parts:

- `RssAnon`: the heap and the stacks.
- `RssFile`: the program file. The kernel loads all of it, so this part is
  about the size of the binary. A smaller binary lowers RSS by the same amount.

The `runtime` object in `/status` shows the Go heap, the stacks, and the total
memory from the system. Use it with `RssAnon` to see where the heap memory goes.
The `rss` field in the same object is the RSS value of the daemon in bytes.

## Security

- The daemon keeps only `CAP_BPF` and `CAP_NET_ADMIN`. procd drops all other
  capabilities.
- The status API listens on loopback only and is read-only. LuCI reaches it
  through rpcd ACLs.
- Feed downloads use HTTPS with CA checks, an optional SHA-256 or signature
  check, and a size limit for each feed. Feeds that contain very broad prefixes
  (shorter than /8 for IPv4 or /16 for IPv6) or allowlisted addresses are
  rejected.
- All runtime state is in RAM. The feed cache is in `/tmp`.

## Known limits

- The sensor reads packets before the firewall and before connection
  tracking. Packets that the firewall drops are still seen.
- UDP replies look like scans. serpent does not count UDP from a source
  port below 1024, or from ports 3478, 4500, 5349, 5353, and 19302, to a
  port of 1024 or more. A UDP scan that starts from source port 53 to high
  ports is not detected.
- ACK scans (`nmap -sA`) send bare ACK packets, which look like normal traffic.
  serpent does not report them.
- Fragmented scans: only a first fragment with fewer than 14 TCP bytes is reported,
  as a `tcp_probe`. Later fragments carry no ports and are only counted. A first
  fragment with a full TCP header is classed by its flags like any other packet.
- A source that keeps scanning gets one alert when it starts. While it stays
  active, the analyzer sends a continuing detection every half summary window
  (150 s by default). The policy writes one summary for each 5-minute window,
  with no new alert. A new alert comes only after a quiet gap of 60 s or more.
- The policy keys `ext_scan` and `brute_force` on the source, not on the port. A
  source that tries many ports on several addresses gets one alert for each summary
  window, and the summary lists up to 32 ports.
- `ext_scan` has two more checks. They use the same rule name and ATT&CK IDs,
  and set `serpent.variant`:
  - `slow`: one source hits 30 ports of one address in 10 minutes. It keeps
    the source key of the policy, so a slow scan and a fast scan from one
    source give one alert in a window. While the basic check reports a
    source, the slow check stays quiet.
  - `subnet`: two or more sources of one /24 (IPv4) or /48 (IPv6) network hit
    40 ports of one address in 60 s. Sources that the basic check reports do
    not count. Replies from game servers in one network to many NAT ports can
    look like this. Three servers with 13 NAT ports each (39 ports) stay
    below the default. The policy keys this check on the network, so the
    members of the network give one alert. `serpent.source_prefix` holds the
    network.
  - The slow check keeps at most 512 keys and `slow_ports` ports for each key.
    The subnet check keeps at most 128 keys and 64 (source, port) pairs for
    each key. Together they use at most about 3.8 MB of heap.
- Each detector state keeps its keys in the order of the last observation.
  When a state is full, the key with the oldest observation goes first, with
  no scan of all keys. New sources thus cost the same for each packet as
  known sources.
- A device that is deleted and recreated is detached for its absence plus
  about 1 s. serpent logs the removal about 1 s after the device is gone,
  and attaches about 1.0 to 1.2 s after the device returns (measured on
  OpenWrt 25.12, kernel 6.12, three cycles of a VLAN device). Packets in
  that time are not seen. A link that goes down and up keeps the
  attachment, so it causes no gap.
- A carrier-grade NAT address on the WAN means that scans from the
  internet do not reach the router.

## Platforms

| Tier | Targets | Support |
| --- | --- | --- |
| 1 | OpenWrt 25.12+ aarch64 (for example filogic, ipq807x, bcm2711/2712) and x86_64 | Packages. Runtime tests with eBPF. |
| 2 | armv7, mipsel_24kc, i386 | Cross-build check only. No package. |

Packages are `.apk` only. Each target needs kernel 6.6 or later for TCX.
OpenWrt 25.12 ships kernel 6.12. Install with `apk add luci-app-serpent`, which
also installs `serpent`.

## Migration From serpent-wrt v0.x

The `serpent` package conflicts with the v0.x `serpent-wrt` package, so the two
daemons never run together. The configuration moves from YAML to UCI. To migrate,
remove the old package (`apk del serpent-wrt`), then install `serpent`.
