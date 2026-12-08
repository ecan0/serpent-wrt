# Security Policy

## Report a vulnerability

Report a vulnerability in private. Do not open a public issue.

Use [private vulnerability reporting](https://github.com/ecan0/serpent-wrt/security/advisories/new)
on this repository. Include:

- the serpent version and the output of `serpent status`
- the device, CPU type, and OpenWrt release
- the steps to cause the problem
- the effect you found

You get a first answer within 7 days. A fix for a confirmed vulnerability is
released as soon as it passes the tests. The release notes name the reporter,
unless the reporter asks not to be named.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| Older releases | No |

## Scope

In scope: the daemon, the eBPF programs, the `.apk` packages, the package feed
and its signing, and `luci-app-serpent`.

Out of scope:

- attacks that need root access on the router
- attacks that serpent does not detect. These are listed in
  [docs/detection-coverage.md](docs/detection-coverage.md). Report them as a detection report.
- the legacy `serpent-wrt` v0.x code

## Design limits

serpent is a detect-only sensor. It does not read packet payloads. It runs with
only `CAP_BPF` and `CAP_NET_ADMIN`. Blocking is off by default.
