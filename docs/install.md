# Install Guide

This guide shows how to install serpent on an OpenWrt router, check that it
works, and remove it. Use SSH to run the commands on the router.

Until `v1.0.0`, serpent releases are in the `testing` feed. The steps use that
feed. serpent is a detect-only sensor. It reports matches and leaves traffic unchanged.

## Before you start

You need:

- OpenWrt 25.12 or later, with kernel 6.6 or later
- an aarch64 or x86_64 router. Use `apk --print-arch` to see the architecture.
- a WAN connection that has a public address. Behind carrier-grade NAT, scans
  from the internet cannot reach the router. See [Check the result](#check-the-result).

Do not install the legacy `serpent-wrt` daemon and serpent on the same router.
See [hardware.md](hardware.md) for the devices that were tested.

## Install

1. Add the signing key of the feed:

   ```sh
   wget -O /etc/apk/keys/serpent-wrt.pem https://ecan0.github.io/serpent-wrt/serpent-wrt.pem
   ```

2. Add the feed:

   ```sh
   echo "https://ecan0.github.io/serpent-wrt/apk/25.12/testing/$(apk --print-arch)/packages.adb" \
     > /etc/apk/repositories.d/serpent.list
   apk update
   ```

3. Install the packages. `luci-app-serpent` is optional. It adds a status and
   settings page to LuCI.

   ```sh
   apk add serpent luci-app-serpent
   ```

The install script enables and starts the service. It runs `serpent doctor`
and writes each failed check to the system log. The install does not stop when
a check fails.

## Set the network device

serpent attaches to the devices of the networks in the `wan` firewall zone. This
is correct for most routers. Do nothing if the zone is right.

To set the devices yourself, for example for a PPPoE connection:

```sh
uci add_list serpent.main.device='pppoe-wan'
uci commit serpent
/etc/init.d/serpent reload
```

The device must be the network device that carries the internet connection. Do
not use a switch port. To see the devices, run `ubus call network.device status`.

By default, serpent also watches the LAN devices for traffic to threat feed
addresses. To turn this off, run `uci set serpent.main.lan_zone=''`, then
`uci commit serpent`, then `/etc/init.d/serpent reload`.

## Check the result

Run these commands on the router:

```sh
serpent version
serpent doctor
serpent status
```

`serpent doctor` checks the kernel, bpffs, BPF, TCX, the configuration, the WAN
devices, and carrier-grade NAT. Each failed check has a message that tells you
what to change. `serpent status` shows that the daemon runs, which devices have
a program attached, and the state of the feeds and sinks.

To prove that detection works, run `serpent selftest` as root. It sends test
packets through the kernel program and the detection pipeline. It does not send
packets to the network.

Events are in `/tmp/serpent/events.json`. To see the last events, run
`ubus call serpent events '{"limit":20}'`. To see the log of the daemon, run
`logread -e serpent`.

## Turn on options

All settings are in `/etc/config/serpent`. Each option has a comment. After you
change a setting, run `uci commit serpent` and `/etc/init.d/serpent reload`.

- **Threat feeds.** All feeds are off. Read the terms of a feed, then set
  `enabled '1'` in its `config feed` section.
- **Syslog.** To send events to a SIEM, set the `syslog` sink. Examples for
  Wazuh are in [contrib/siem](../contrib/siem/README.md).
- **Allowlist.** To stop events from a known source, add it with
  `list suppress` in the `policy` section.

The data that serpent stores and sends is in [privacy.md](privacy.md).

## Upgrade

```sh
apk update
apk upgrade serpent luci-app-serpent
```

The upgrade restarts the daemon. The sensor is off for about 50 ms. Your
`/etc/config/serpent` stays. A new default file goes to
`/etc/config/serpent.apk-new`. The configuration also stays after `sysupgrade`.

To go back to an older version, see [packaging.md](packaging.md).

## Remove

```sh
apk del luci-app-serpent serpent
rm /etc/apk/repositories.d/serpent.list
rm /etc/apk/keys/serpent-wrt.pem
```

The removal stops and disables the service. After it, check that no pin stays
in bpffs:

```sh
ls /sys/fs/bpf/serpent
```

The command must report that the path does not exist. To delete the settings and the address hash key, remove
`/etc/config/serpent` and `/etc/serpent/lan.key`.

## Problems

- `serpent doctor` shows `FAIL`: follow the message. A kernel older than 6.6, or
  a kernel without BPF or TCX, cannot run serpent.
- The status shows no attached device: set the device as shown above.
- No alert for a scan from the internet: run `serpent doctor`. Check for
  carrier-grade NAT, and check the detection limits in
  [detection-coverage.md](detection-coverage.md).

To report a problem, open an issue and use the bug report form.
