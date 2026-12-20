# serpent

<p align="center">
  <img src="docs/assets/serpent-wrt.svg" width="280" alt="serpent logo">
  <br>
  <img src="docs/assets/serpent-wrt-ascii.png" width="806" alt="serpent-wrt ASCII wordmark">
</p>
<br>

serpent is an open-source, low-resource intrusion detection sensor for OpenWrt.
It watches inbound traffic with an eBPF program on TCX ingress, before the
firewall. It detects port scans, brute-force attempts, and traffic from
known-bad sources in threat feeds.

## Status

serpent is a rebuild of the legacy `serpent-wrt`. The latest release is
[v0.5.0](https://github.com/ecan0/serpent-wrt/releases/tag/v0.5.0), a
detect-only pre-release with binaries for amd64 and arm64 and `.apk` packages
for OpenWrt. The target for
`v1.0.0` is January 7, 2027.

- Install: [docs/install.md](docs/install.md)
- Design: [docs/architecture.md](docs/architecture.md)
- Roadmap: [docs/roadmap.md](docs/roadmap.md)
- Detection coverage: [docs/detection-coverage.md](docs/detection-coverage.md)
- Privacy: [docs/privacy.md](docs/privacy.md)

The legacy code and releases are in
[`ecan0/serpent-wrt-legacy`](https://github.com/ecan0/serpent-wrt-legacy) (archived).
Do not install the legacy daemon and serpent on the same router.

## Requirements

- OpenWrt 25.12 or later, kernel 6.6 or later with TCX.
- aarch64 or x86_64 for packages.
- `ca-bundle` for threat feeds over HTTPS.
- `rpcd-mod-ucode` and the ucode modules `fs`, `uci`, and `socket` for the ubus object (installed as dependencies).
- About 15 MB of RAM for the daemon with feeds on, measured on aarch64. This is the
  RSS value. See [Memory use](docs/architecture.md#memory-use).

## Detections and outputs

All settings are in `/etc/config/serpent`.

| Rule | Default trigger | Severity |
| --- | --- | --- |
| `ext_scan` | 15 destination ports from one source to one address in 60 s. Slow check: 30 ports in 10 min. Subnet check: 30 ports from two or more sources of one /24 (IPv4) or /48 (IPv6) network in 60 s | 3 |
| `brute_force` | 20 attempts to one port, or one port on 5 addresses, in 60 s | 5 |
| `feed_match` | Traffic from a feed entry (inbound) or from the LAN to a feed entry (outbound) | 4 / 7 |

- The first detection of a source makes an alert at once. A later detection
  from the same source, in the summary window (5 min), makes one summary
  event at the end of the window. A source that keeps scanning gets one
  alert when it starts, then one summary for each 5-minute window while it
  stays active. A new alert comes only after a quiet gap.
- Events use ECS field names. They go to `/tmp/serpent/events.json` (in RAM,
  rotated at 1 MiB). Syslog (udp, tcp, or tls) is optional. See
  [contrib/siem](contrib/siem/README.md) for Wazuh examples.
- Before an event goes to syslog, LAN addresses are hashed by default
  (`lan_identifiers`: `none`, `omit`, or `hash`). The hash key is in
  `/etc/serpent/lan.key`.
- The threat feeds (Spamhaus DROP, abuse.ch Feodo Tracker, FireHOL level1)
  are off. Read the terms of each feed before you turn it on. Feeds are kept
  in `/tmp/serpent/feeds` and are fetched only after the clock is set.
- If the WAN address is in 100.64.0.0/10 (carrier-grade NAT), scans from the
  internet cannot reach the router. `serpent doctor` and `serpent status`
  show this. Outbound feed matches still work.

The rpcd plugin exposes the ubus object `serpent`. Run
`ubus call serpent status`, `ubus call serpent doctor`, or
`ubus call serpent events '{"limit":20}'` (1 to 500, default 50). The `events`
reply has a `cursor`. Give it in the next call, for example
`ubus call serpent events '{"cursor":"1234:5678"}'`, to get only the new events.
When the log rotated, the reply has `reset` set to true and holds the last
events. LuCI needs the `luci-app-serpent` ACL group to read these methods.

## Build

Go 1.26 or later. The compiled eBPF object is in the repository, so a build
needs no clang.

| Command | Result |
| --- | --- |
| `make build` | Static binaries in `out/` for amd64 and arm64 |
| `make test` | Unit tests (T0) |
| `make test-bpf` | eBPF program and attach tests (T1). They run as root through `sudo`. |
| `make test-rpcd` | rpcd ucode plugin tests, run in an OpenWrt rootfs container (needs podman) |
| `make pot` | Rewrite the LuCI translation template `luci-app-serpent/po/templates/serpent.pot` |
| `make lint` | gofmt, go vet, golangci-lint, shellcheck |
| `make generate` | Rebuild the eBPF object from `bpf/` (needs clang, llvm-strip, and libbpf headers) |

On the router, `serpent doctor` checks the kernel, bpffs, BPF, TCX, the
configuration, the WAN devices, and carrier-grade NAT. `serpent status` shows
the running daemon, the feeds, and the sinks.

## License

GPL-2.0. See [LICENSE](LICENSE). This license applies to the daemon, the eBPF
programs, and `luci-app-serpent`.
