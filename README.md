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

serpent is a rebuild of `serpent-wrt` v0.x. There is no release yet.
The target for `v1.0.0` is January 7, 2027.

- Design: [docs/architecture.md](docs/architecture.md)
- Roadmap: [docs/roadmap.md](docs/roadmap.md)

The v0.x code and releases are in
[`ecan0/serpent-wrt-legacy`](https://github.com/ecan0/serpent-wrt-legacy) (archived).
Do not install v0.x and serpent on the same router.

## Requirements

- OpenWrt 25.12 or later, kernel 6.6 or later with TCX.
- aarch64 or x86_64 for packages.

## License

GPL-2.0. See [LICENSE](LICENSE). This license applies to the daemon, the eBPF
programs, and `luci-app-serpent`.
