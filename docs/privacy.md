# Privacy Statement

Status: 2026-12-08. This statement applies to serpent `v0.6.0`.

serpent sends no data to the serpent project. It has no telemetry, no crash
report, no update check, and no account. The project does not run a server that
receives data from your router.

## What serpent reads

serpent reads the packet headers of inbound traffic on the WAN devices. It reads
the headers of outbound traffic on the LAN devices for feed matches. It does not
read packet payloads. It does not record DNS names, URLs, or user names.

## What serpent stores

An event holds the time, the rule, the source address and port, the destination
address and port, the protocol, and the router host name. Events are stored in
`/tmp/serpent/events.json`. This file is in RAM, is limited to 1 MiB, and is lost
when the router restarts. Detection counters are in RAM and are lost when the
daemon stops.

serpent stores two items on flash:

- its configuration in `/etc/config/serpent`
- the key in `/etc/serpent/lan.key`, used to hash LAN addresses (see below)

Source addresses in events are the addresses of remote hosts that contacted your
router. These can be personal data in some laws. Handle the event log with care.

## What leaves the router

Nothing leaves the router in the default settings, except as listed here.

| Item | When | Where it goes |
| --- | --- | --- |
| Threat feed download | You turn on a feed. The download is repeated on a schedule. | The feed host: `www.spamhaus.org`, `feodotracker.abuse.ch`, or `raw.githubusercontent.com`. The host sees the router public address, the time, and the User-Agent `serpent-wrt-feed`. serpent does not send event data. |
| Syslog events | You turn on the syslog sink and set an address. | The address that you set. |
| Package install and update | You run `apk` with the serpent feed. | `ecan0.github.io`, a GitHub Pages site. GitHub can log the request. This is a feature of `apk`, not of serpent. |

The status API listens on `127.0.0.1` only. You cannot change this to a
non-loopback address.

## LAN addresses

By default, serpent hashes LAN addresses with a keyed hash before an event goes
to syslog (`lan_identifiers 'hash'`). The same address gives the same hash, so a
SIEM can correlate events without the real address. You can set `omit` to remove
LAN addresses or `none` to send them unchanged. The local event file in RAM keeps
the real addresses.

Remote addresses are not hidden. A syslog event holds the address of each remote
host.

## Your responsibility

If you send events to a SIEM or to a third party, you decide who can read them.
Use the `tls` protocol for syslog over a network that you do not control.

## Questions

Ask in a [GitHub issue](https://github.com/ecan0/serpent-wrt/issues). To report
a privacy vulnerability, follow [SECURITY.md](../SECURITY.md).
