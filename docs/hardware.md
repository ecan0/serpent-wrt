# Supported Hardware

Status: 2026-12-08. This list applies to serpent `v0.5.0`. It changes when the
`v0.6.0` soak test ends.

## Requirements

- OpenWrt 25.12 or later. The packages are apk v3 packages.
- Linux kernel 6.6 or later with TCX. serpent needs BPF, bpffs, and the
  `sched_cls` program type. It needs no BTF.
- An aarch64 or x86_64 CPU. serpent has no package for mips, mipsel, arm, or
  other 32-bit CPUs.

Run `serpent doctor` on your router. It checks the kernel, bpffs, BPF, TCX, and
the WAN devices.

## Packages

The feed has one set of packages for each apk architecture:

| apk architecture | CPU | Binary |
| --- | --- | --- |
| `x86_64` | x86_64 | amd64 |
| `aarch64_cortex-a53` | aarch64 | arm64 |
| `aarch64_generic` | aarch64 | arm64 |

Use `apk --print-arch` to see the architecture of your router. If it is not in
the list, there is no package for it.

## What was tested

| Platform | OpenWrt | Kernel | What was tested |
| --- | --- | --- | --- |
| x86_64 virtual machine | 25.12.6 | 6.12.112 | The packaged serpent: install, upgrade, rollback, and a suite of attack and benign traffic. See [detection-coverage.md](detection-coverage.md). |
| GL.iNet Flint 2 (MediaTek MT7986, aarch64) | 25.12.6 | 6.12.112 | A prototype of the TCX program. It attached to the WAN and LAN devices. It saw the first packets of each new flow with hardware flow offload on. It worked with SQM (`cake`). The prototype used about 6 MB of RAM. |

The kernel probe found TCX ingress and egress, ring buffers, and the LPM and
LRU maps on both platforms.

## What was not tested

- **The apk package on a hardware router.** The `v0.6.0` soak test runs the
  daemon on the Flint 2 from a temporary directory. It does not test the
  package install or the procd service. The result will be added here.
- **Inbound scans with hardware flow offload on.** The WAN of the Flint 2 test
  was behind carrier-grade NAT, so no scan from the internet reached the router.
  A new inbound flow is not offloaded before the first reply, so serpent must
  see it. This is not proved on hardware.
- **PPPoE and VLAN-tagged WAN connections on hardware.** These were tested on
  the virtual machine only.
- **LTE (raw IP) connections.** The program has a parser for raw IP devices. No
  test used a real LTE device.
- **Switch-tagged (DSA) VLAN devices.**
- **Other OpenWrt releases.** Releases before 25.12 are not supported. Snapshot
  builds are not tested.
- **Other devices.** A device that meets the requirements is likely to work. It
  is not listed until someone tests it.

## Tell us about your device

If you run serpent on a device that is not in the table, open an issue with the
bug report form. Add the device, the output of `serpent doctor`, and the
result.
