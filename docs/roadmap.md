# Roadmap

Status: updated 2026-12-02. Dates are targets and can change.

serpent replaces `serpent-wrt` v0.x. The v0.x line ended at `v0.7.0`. Its code
and releases stay read-only in
[`ecan0/serpent-wrt-legacy`](https://github.com/ecan0/serpent-wrt-legacy).
The design is in [architecture.md](architecture.md).

![serpent roadmap: serpent-wrt ended at v0.7.0 and is archived; serpent ships v0.1.0 to v0.3.0 in December 2026 and v1.0.0 on Jan 7, 2027](assets/roadmap.svg)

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

| Version | Target | Content |
| --- | --- | --- |
| `v0.1.0` | Dec 13, 2026 | eBPF WAN ingress program, Go loader, ring buffer source, UCI configuration, `serpent doctor` basics |
| `v0.2.0` | Dec 20, 2026 | `ext_scan`, `brute_force`, `feed_match`; LAN hook for outbound feed matches; feed fetcher; summaries per source and window; JSON (ECS) log and syslog; CGNAT notice |
| `v0.3.0` | Dec 27, 2026 | `.apk` packages for aarch64 and x86_64; `luci-app-serpent` status and settings; optional block (off by default); `serpent selftest`, `serpent audit`, ubus status; OpenWrt VM replay in CI |
| `v1.0.0-rc.N` | Jan 1 to 6, 2027 | Release candidates. Release blockers only. |
| `v1.0.0` | Jan 7, 2027 | First stable release |
| `v1.1` | Q1 2027 | Prometheus `/metrics`, conntrack source for targets without eBPF, IPv6 cases in the VM replay, signed and attested release assets |
| `v1.2` | Q1 2027 | Webhook and OTLP sinks, container image, measured evaluation on hardware |

After `v1.0.0`, serpent is offered to the `openwrt/packages` feed.

### v1.0.0 Exit Criteria

- The VM replay detects a scan that the firewall drops.
- `brute_force` and feed matches in both directions fire in the same replay.
- RSS is 16 MiB or less on aarch64. The kernel maps stay inside a documented
  limit. The binary stays inside the CI size budget.
- Each event validates against the ECS subset in [architecture.md](architecture.md).
- With blocking enabled, a blocked source is dropped at WAN ingress, an
  allowlisted address is never blocked, an expired entry stops dropping while the
  daemon is stopped, and stopping the daemon detaches the programs.
- Removing the package leaves no pin in `/sys/fs/bpf/serpent` and no attached program.

## Tests

| Tier | Runs | Proves |
| --- | --- | --- |
| T0 Go unit and replay tests | each commit | detector logic |
| T1 eBPF program tests (`BPF_PROG_TEST_RUN`) | each commit | kernel program logic |
| T2 network-namespace matrix | each pull request | packet visibility and detection |
| T3 OpenWrt VM replay | runtime and packaging changes | OpenWrt behavior, install, upgrade, rollback |
| T4 full lab and hardware router | optional before a release | visibility with flow offload |
| T5 300 s resource test on hardware | each release | CPU and memory on a router |

CI runs on GitHub-hosted runners.

## Development

- Work happens on `main`. Commits use Conventional Commits.
- release-please makes the version bumps and the changelog.
- Pre-releases (`v0.x`, `-rc.N`) go to the `testing` package feed. Releases from
  `v1.0.0` go to the `stable` feed.
