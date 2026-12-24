# Roadmap

Status: updated 2026-12-19. Dates of releases that are not out yet are targets and can change.

serpent replaces `serpent-wrt` v0.x. The v0.x line ended at `v0.7.0`. Its code
and releases stay read-only in
[`ecan0/serpent-wrt-legacy`](https://github.com/ecan0/serpent-wrt-legacy).
The design is in [architecture.md](architecture.md).

![serpent roadmap: serpent-wrt ended at v0.7.0 and is archived; serpent ships v0.1.0 to v0.9.0 in December 2026, release candidates on Jan 1 to 6, 2027, and v1.0.0 on Jan 7, 2027; v1.1 and v1.2 follow in Q1 2027](assets/roadmap.svg)

The serpent releases `v0.7.0` to `v0.9.0` are new releases of serpent. They
are not the releases of the archived `serpent-wrt` line with the same numbers.

Edit the diagram source in [assets/roadmap.drawio](assets/roadmap.drawio) with
draw.io. Export it to SVG with the diagram embedded.

## Why A Rebuild

Tests of v0.6.0 found these limits in the conntrack-based sensor:

| Finding | Change in serpent |
| --- | --- |
| The firewall drops inbound scans before conntrack records them. | Watch packets with eBPF on TCX ingress, before the firewall. |
| Above 16,384 connections, polling stops new-flow detection, and memory and CPU use go up. | Use kernel events. Do not poll. |
| A 10 s poll misses short connections. | No polling. |
| Hardware flow offload hides most bytes from conntrack. | Detect new attempts, not volume. |

## Milestones

| Version | Date | Content |
| --- | --- | --- |
| `v0.1.0` | Released Dec 2, 2026 | eBPF WAN ingress program, Go loader, ring buffer source, UCI configuration, `serpent doctor` basics |
| `v0.2.0` | Released Dec 2, 2026 | `ext_scan`, `brute_force`, `feed_match`; LAN hook for outbound feed matches; feed fetcher; summaries per source and window; JSON (ECS) log and syslog; CGNAT notice |
| `v0.3.0` | Released Dec 3, 2026 | `.apk` packages for aarch64 and x86_64; `luci-app-serpent` status and settings; `serpent selftest`, `serpent audit`, ubus status; signed package feed |
| `v0.4.0` | Released Dec 5, 2026 | One alert, then one summary for each window, for a continuous scan; syslog format and framing options; ucode rpcd plugin that reads status in process; LuCI translation template |
| `v0.5.0` | Released Dec 7, 2026 | Detection coverage: results against a suite of attack techniques and benign traffic, detector fixes from those results, a list of attacks serpent does not detect, and a detection coverage document |
| `v0.6.0` | Released Dec 19, 2026 | Install guide, supported hardware list, issue templates, privacy statement, 24 h soak test on a hardware router, parse-error counters by check, memory limits for the daemon |
| `v0.7.0` | Released Dec 21, 2026 | Live Status page in LuCI: rates every 2 seconds, graphs of the last 5 minutes, process memory, and new detections without a page reload |
| `v0.8.0` | Released Dec 21, 2026 | Slow scan and subnet scan checks in `ext_scan` |
| `v0.9.0` | Dec 31, 2026 | Tool hint on scan alerts. New Status page in LuCI: a graph of the detections of each hour by type, filters for the graph and the list, and browser notifications for new alerts. Last feature release before `v1.0.0` |
| `v1.0.0-rc.N` | Jan 1 to 6, 2027 | Release candidates. Release blockers only. Bugs found in earlier releases are fixed before the first candidate. |
| `v1.0.0` | Jan 7, 2027 | First stable release |
| `v1.1` | Q1 2027 | Block action (off by default), Prometheus `/metrics`, conntrack source for targets without eBPF, IPv6 cases in the VM replay, signed release assets |
| `v1.2` | Q1 2027 | Webhook and OTLP sinks, container image, measured evaluation on hardware |

After `v1.0.0`, serpent is offered to the `openwrt/packages` feed.

### Research

These topics are research. Each one ends with a short note and a decision:
add it to a later release, or drop it. None of them blocks `v1.0.0`. Work from
the slow and distributed scan topic is in `v0.8.0`. Work from the
passive fingerprint topic is planned for `v0.9.0`, if the research shows a
reliable result.

- TLS client fingerprints (JA3, JA4) and SSH client fingerprints (HASSH)
- Slow and distributed scan detection
- UDP and ICMP scan detection
- DNS tunneling and generated-domain detection
- Beacon timing analysis
- Decoy ports and tarpits on the router
- Passive device fingerprints, and the traces that attack tools leave
- How autonomous agents scan, and how to detect them
- The effect of QUIC, ECH, and encrypted DNS on what a router can see
- Logon attempts on one reused connection (for example FTP or HTTP keep-alive)

### v1.0.0 Exit Criteria

- The VM replay detects a scan that the firewall drops.
- `brute_force` and feed matches in both directions fire in the same replay.
- The daemon uses 16 MiB of memory or less on aarch64 (RSS, see
  [Memory use](architecture.md#memory-use)), in a 24 h soak with feeds on. The
  kernel maps stay inside a documented limit. The binary stays inside the CI
  size budget.
- Each event validates against the ECS subset in [architecture.md](architecture.md).
- Stopping the daemon detaches the programs.
- Removing the package leaves no pin in `/sys/fs/bpf/serpent` and no attached program.

## Tests

| Tier | Runs | Proves |
| --- | --- | --- |
| T0 Go unit and replay tests | each commit | detector logic |
| T1 eBPF program tests (`BPF_PROG_TEST_RUN`) | each commit | kernel program logic |
| T2 network-namespace matrix | each pull request | packet visibility and detection |
| T3 OpenWrt VM replay (run by hand, not in CI) | runtime and packaging changes | OpenWrt behavior, install, upgrade, rollback |
| T4 full lab and hardware router | optional before a release | visibility with flow offload |
| T5 300 s resource test on hardware | each release | CPU and memory on a router |

CI runs on GitHub-hosted runners.

## Development

- Work happens on `main`. Commits use Conventional Commits.
- A tag that starts with `v` starts the release workflow. The owner approves
  the signing job. The release notes are written by hand.
- Pre-releases (`v0.x`, `-rc.N`) go to the `testing` package feed. Releases from
  `v1.0.0` go to the `stable` feed.
