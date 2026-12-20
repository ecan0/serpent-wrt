# Detection Coverage

Status: 2026-12-08. Data from serpent `v0.4.0` with the default settings.

This document tells you which attack techniques serpent detects, with which rule,
and which techniques it does not detect. serpent is a detect-only sensor. It sees
packets on the router before the firewall. It does not read payloads.

## Method

An adversary emulation suite sent each technique through an OpenWrt router that ran
serpent. The suite used the tools of a real attacker: nmap, masscan, hydra, ncrack,
impacket, and custom clients. Each scenario states an expected result:

| Result | Meaning |
| --- | --- |
| `detect` | serpent must send an alert with the expected rule. |
| `no_detect` | The traffic is below a limit. serpent must not send an alert. |
| `known_gap` | serpent does not detect this technique. The suite checks that the gap is still true. |

serpent restarted before each scenario, so one scenario cannot change the alerts of
the next. The suite also sent the alerts to Wazuh through syslog and checked the
Wazuh rule IDs in `contrib/siem/wazuh/`.

The `v0.5.0` fixes were checked with the same suite on a development build before
the release. The scan and feed scenarios gave the same results as `v0.4.0`, except
the four fixed scans, which now give an `ext_scan` alert.

## Summary

| Area | Scenarios | Detected | Below a limit | Known gap |
| --- | --- | --- | --- | --- |
| Port scans | 19 | 9 | 1 | 9 |
| Password attacks | 11 | 7 | 1 | 3 |
| Threat feed matches | 2 | 2 | 0 | 0 |
| After a compromise | 4 | 0 | 0 | 4 |
| Benign traffic | 5 profiles | 0 false alerts | | |

## Port Scans (`ext_scan`, ATT&CK T1046)

`ext_scan` fires when one source sends to 15 distinct ports of one address in 60 s.

| Technique | Tool | v0.4.0 result | Note |
| --- | --- | --- | --- |
| TCP SYN scan | `nmap -sS` | Detected | Alert after about 0.3 s and 12 to 14 packets. |
| TCP connect scan | `nmap -sT` | Detected | |
| SYN scan from source port 53 or 80 | `nmap -sS -g` | Detected | |
| SYN scan over IPv6 | `nmap -6 -sS` | Detected | |
| SYN scan in 16-byte fragments | `nmap --mtu 16` | Detected | The first fragment holds the TCP flags. |
| Decoy scan, 5 decoys | `nmap -D` | Detected | One alert for each source. |
| Fast sweep of 5 addresses | `masscan` | Detected | |
| UDP scan from a high source port | `nmap -sU` | Detected | |
| FIN, NULL, and Xmas scans | `nmap -sF`, `-sN`, `-sX` | Not detected | Fixed in `v0.5.0`. Detected after about 1.3 s and 25 packets. |
| SYN scan in 8-byte fragments | `nmap -f` | Not detected | Fixed in `v0.5.0`. Detected after about 0.4 s and 14 packets. |
| ACK scan | `nmap -sA` | Not detected | Limit. A bare ACK looks like normal traffic. |
| UDP scan from a source port below 1024 | `nmap -sU -g 53` | Not detected | Limit. Replies from DNS, NTP, and QUIC servers come from these ports. |
| Slow scan, one port each 5 s | `nmap --scan-delay 5s` | Not detected | Fixed in `v0.8.0` by the slow check: 30 ports in 10 minutes. |
| Scan from 10 sources, 10 ports each | `nmap -S` | Not detected | Fixed in `v0.8.0` by the subnet check, when the sources are in one /24 (IPv4) or /48 (IPv6) network. Sources in different networks are not detected. |
| 14 ports in 60 s | `nmap` | Not detected (expected) | Below the limit. |

From `v0.9.0`, an `ext_scan` alert names the tool when the SYNs look like
`nmap -sS` or `masscan` (`serpent.tool_hint`, and "looks like nmap" in the
message). The hint is a guess from the TCP window, the header length, and
the first option. A tool can change these fields. A `connect()` scan and a
scan in fragments get no hint.

## Password Attacks (`brute_force`, ATT&CK T1110)

`brute_force` fires when one source makes 20 connection attempts to one port in 60 s,
or sends to one port on 5 addresses.

| Technique | Tool | v0.4.0 result | Note |
| --- | --- | --- | --- |
| SSH password guessing | `hydra`, `ncrack` | Detected | |
| SMB logon attempts | impacket | Detected | |
| HTTP basic authentication, 5 addresses | `hydra http-get` | Detected | |
| FTP, 5 addresses at the same time | `hydra -M` | Detected | |
| Password spray over 5 addresses | `hydra` | Detected | ATT&CK T1110.003. |
| One port on 5 addresses | `nmap` | Detected | |
| One port on 4 addresses | `nmap` | Not detected (expected) | Below the limit. |
| Slow SSH guessing, one try each 4 s | `hydra -c 4` | Not detected | Limit. Fewer than 20 attempts in 60 s. |
| Many FTP tries on one address | `hydra` | Not detected | Limit. The rule counts connections. The FTP server kept each connection open for many tries. |
| Many passwords over 2 connections | custom FTP client | Not detected | Same limit. |

## Threat Feed Matches (`feed_match`)

| Technique | v0.4.0 result | Note |
| --- | --- | --- |
| Inbound connection from a feed address | Detected | Alert after about 0.03 s. |
| LAN host connects to a feed address | Detected | Alert after about 0.05 s. |

A feed entry must be a global address. serpent rejects private, documentation, and
benchmark addresses in a feed.

## After a Compromise

serpent has no detector for these techniques. It detects them only when the remote
address is in a feed.

| Technique | ATT&CK | v0.4.0 result |
| --- | --- | --- |
| Reverse shell to a remote host | T1059.004 | Not detected |
| HTTP beacon each 20 s | T1071.001 | Not detected |
| DNS TXT tunnel | T1071.004 | Not detected |
| Data transfer over HTTPS, 5 MiB | T1048.002 | Not detected |

## Benign Traffic

Five synthetic profiles ran for 3 minutes each: web browsing, CDN fan-out, DNS and NTP
bursts, game and peer-to-peer UDP, and a backup upload. serpent sent no alert. The rate
is 0 alerts for each hour for each profile. The runs were short. A longer test on a
real router is part of `v0.6.0`.

## Other Observations

- A sweep of many ports across the 5 public addresses of one router gave one
  `brute_force` alert for each port in `v0.4.0`. One agent run gave 342 alerts for one
  source. From `v0.5.0`, a source gets one `brute_force` alert for each summary window.
  The summary lists up to 32 of the ports.
- In `v0.4.0`, summaries that the daemon wrote when it stopped had a time 5 minutes
  after the stop. From `v0.5.0`, they have the stop time.
- The decoy scan gave alerts for the 5 decoys but not for the real source. The cause
  was the firewall of the test namespace: it dropped the sixth new connection of each
  burst. With that limit raised, the scan gives one alert for each of the 6 sources.
- UDP traffic to one port from many source ports gives one observation, so serpent
  does not see UDP password attacks.
- These items are open in the project tracker.

## Wazuh

With syslog in BSD format, the Wazuh rules in `contrib/siem/wazuh/` gave these rule IDs
for the detected scenarios:

| serpent rule | Wazuh rule ID |
| --- | --- |
| `ext_scan` | 100211 |
| `brute_force` | 100212 |
| `feed_match` | 100213 |

Techniques without a serpent alert gave no Wazuh alert.
