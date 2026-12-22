# SIEM integration

serpent writes each event as one JSON document. The document uses
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html)
field names. The daemon has no code for a specific SIEM. Each SIEM parses
the same JSON.

This directory has examples. The `wazuh/` directory has a Wazuh decoder
and Wazuh rules.

## Outputs

serpent has two outputs. You can use the two outputs at the same time.

- **JSON log.** The daemon writes NDJSON: one event on each line. The
  default file is `/tmp/serpent/events.json`. On OpenWrt, `/tmp` is in
  RAM, so the log causes no flash wear. When the file gets to its size
  limit, the daemon renames it to `events.json.1` and starts a new file.
  The daemon keeps one old file. The daemon can also write the lines to
  standard output.
- **Syslog.** The daemon sends RFC 5424 messages over UDP, TCP, or TLS.
  Set `option format 'bsd'` for Wazuh (see below).

Each output has a bounded queue. If an output is slow or down, the
daemon drops events and counts the drops. Detection does not stop.

## Syslog format

Set the format with `option format` in the `sink 'syslog'` section:
`rfc5424` (default) or `bsd`. Use `bsd` for Wazuh: Wazuh decodes only
the header of an RFC 5424 message, and the decoders in `wazuh/` need the
program name in the header. The BSD format is:

```text
<PRI>MMM DD HH:MM:SS HOSTNAME serpent[PID]: MSG
```

The time is UTC. The day is space-padded, as RFC 3164 requires.

The RFC 5424 format is:

```text
<PRI>1 TIMESTAMP HOSTNAME serpent PROCID MSGID - MSG
```

| Part | Value |
|------|-------|
| `PRI` | facility × 8 + severity. The default facility is `local0` (16). |
| `TIMESTAMP` | `@timestamp` of the event, UTC, microseconds |
| `HOSTNAME` | the host name in the configuration, or `-` |
| `APP-NAME` | `serpent` |
| `PROCID` | the process ID of the daemon |
| `MSGID` | `event.action`, for example `ext_scan` |
| `STRUCTURED-DATA` | `-` (none) |
| `MSG` | the event JSON on one line |

Example (one line):

```text
<133>1 2026-12-02T10:00:05.000000Z router serpent 1234 ext_scan - {"@timestamp":"2026-12-02T10:00:05Z","event":{"kind":"alert","category":["network","intrusion_detection"],"action":"ext_scan","severity":3},"rule":{"name":"ext_scan"},"network":{"direction":"inbound","transport":"tcp"},"source":{"ip":"198.51.100.7"},"destination":{"address":"lan-3f9a1c2b"},"observer":{"type":"ids","product":"serpent","version":"0.2.0","hostname":"router"},"serpent":{"observations":42,"ports":[22,23,80,443],"targets":1,"window_seconds":60}}
```

### Severity

| `event.kind` | `event.action` | Syslog severity |
|--------------|----------------|-----------------|
| `alert` | `feed_match` | warning (4) |
| `alert` | `brute_force` | warning (4) |
| `alert` | `ext_scan` | notice (5) |
| `alert` | other | notice (5) |
| `event` | `heartbeat` and other | info (6) |

### Transports

| Transport | Default port | Framing |
|-----------|--------------|---------|
| `udp` | 514 | one message in each datagram |
| `tcp` | 514 | RFC 6587 octet counting (`LENGTH SP MSG`), or a line feed after each message |
| `tls` | 6514 | the same as `tcp`. TLS 1.2 or later. The daemon checks the server certificate against the system roots or a CA file. |

Use line-feed framing for a receiver that does not support octet
counting. The JSON in `MSG` never contains a line feed.

If the connection fails, the daemon connects again. The wait between
attempts doubles after each failure, up to a limit. While the daemon is
disconnected, the output health is not OK and shows the last error.

## ECS fields

| Field | Type | Content |
|-------|------|---------|
| `@timestamp` | date | time of the event |
| `event.kind` | keyword | `alert` for a detection, `event` for health and heartbeat |
| `event.category` | keyword[] | for example `network`, `intrusion_detection` |
| `event.action` | keyword | `ext_scan`, `brute_force`, `feed_match`, or `heartbeat` |
| `event.severity` | long | numeric severity of the detection |
| `event.start`, `event.end` | date | first and last observation in the window |
| `rule.name` | keyword | the detector name. It is the same as `event.action` for detections. |
| `network.direction` | keyword | `inbound` or `outbound` |
| `network.transport` | keyword | `tcp`, `udp`, or other |
| `source.ip`, `source.port` | ip, long | the remote host |
| `destination.ip`, `destination.port` | ip, long | the host or port on your side |
| `source.address`, `destination.address` | keyword | a hashed LAN address (see "LAN redaction") |
| `threat.indicator.ip` | ip | the feed entry that matched |
| `threat.indicator.provider` | keyword | the feed name |
| `threat.technique.id` | keyword[] | MITRE ATT&CK technique IDs |
| `observer.type` | keyword | `ids` |
| `observer.product` | keyword | `serpent` |
| `observer.version` | keyword | the serpent version |
| `observer.hostname` | keyword | the router host name |
| `serpent.count` | long | summary only: number of folded detections after the first |
| `serpent.observations` | long | number of observations behind the event (ports probed or attempts) |
| `serpent.ports` | long[] | distinct destination ports (capped) |
| `serpent.targets` | long | number of distinct destination addresses |
| `serpent.window_seconds` | long | length of the window |
| `serpent.interface` | keyword | the interface that saw the traffic |
| `serpent.variant` | keyword | `ext_scan` only: `slow` or `subnet`. The basic check leaves it out |
| `serpent.source_prefix` | keyword | subnet scan only: the source network, for example `198.51.100.0/24`. `source.ip` is one member |
| `serpent.sources` | long | subnet scan only: number of distinct source addresses |
| `serpent.tool_hint` | keyword | `ext_scan` only: `nmap` or `masscan` when the SYNs look like that tool. A guess, see below |
| `message` | text | a short text for people |

`serpent.tool_hint` comes from three TCP header fields of the SYNs: the
window, the header length, and the first option. nmap `-sS` sends window
1024 with one MSS option. masscan sends window 1024 with no options. No
common Linux, Windows, or macOS stack sends these SYNs. A user can change
the fields, and a scan with `connect()` (`nmap -sT`) uses the SYN of the
host, so it gets no hint. Use the hint as context, not as proof.

A field is not in the JSON when it has no value.

## Heartbeat

The daemon sends a `heartbeat` event at a fixed interval to each output.
Use it to find a router that stopped sending events. Make the SIEM alert
when no heartbeat arrives from an `observer.hostname` for three or more
intervals.

## LAN redaction

You can hide LAN addresses before an event leaves the router. LAN
addresses are:

- private IPv4 (RFC 1918): `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`
- IPv6 unique local: `fc00::/7`
- link-local: `169.254.0.0/16`, `fe80::/10`
- loopback: `127.0.0.0/8`, `::1`

Carrier-grade NAT space (`100.64.0.0/10`) is not LAN. It is on the ISP
side of the router, so it stays visible.

| Mode | Result |
|------|--------|
| `none` | no change |
| `omit` | the daemon removes `source.ip` or `destination.ip` |
| `hash` | the daemon removes the IP and sets `source.address` or `destination.address` to `lan-` and 8 hex digits of HMAC-SHA256(key, address) |

With `hash`, one address always gives the same value with the same key.
The SIEM can correlate events for one LAN host, but it does not see the
address. Keep the key secret. If you change the key, the values change.

Redaction also changes these fields:

- `threat.indicator.ip`: if it is a LAN address, the daemon removes it in
  the two modes. ECS has no indicator field for the hash.
- `message`: the daemon replaces each hidden address in the text. `omit`
  writes `[lan]`. `hash` writes the same `lan-` value as the address
  field. Only a complete address changes: if the daemon hides
  `192.168.1.1`, the text `192.168.1.10` does not change.

## Wazuh

The `wazuh/` directory has two files:

- `serpent_decoders.xml`: a decoder for the syslog messages.
- `serpent_rules.xml`: rules for the decoded events.

The rules use IDs 100200 to 100299. These rules replace the rules for
serpent-wrt 0.1 and earlier, which used the same range and other field
names. Remove the old files before you install the new files. If the
range is in use on your manager, change the IDs.

### Install

1. Copy the files to the Wazuh manager:

   ```sh
   cp wazuh/serpent_decoders.xml /var/ossec/etc/decoders/
   cp wazuh/serpent_rules.xml /var/ossec/etc/rules/
   ```

2. Let the manager receive syslog from the router. Add this block to
   `/var/ossec/etc/ossec.conf`. Replace the addresses with your values.

   ```xml
   <remote>
     <connection>syslog</connection>
     <port>514</port>
     <protocol>udp</protocol>
     <allowed-ips>192.0.2.1/32</allowed-ips>
     <local_ip>192.0.2.10</local_ip>
   </remote>
   ```

   Wazuh syslog over TCP splits messages at line feeds. For TCP, set the
   serpent syslog framing to line feed. Wazuh does not receive syslog
   over TLS. For TLS, send to a relay (for example rsyslog or syslog-ng)
   that forwards to Wazuh.

3. Test the decoder. Run `/var/ossec/bin/wazuh-logtest` and paste the
   example message from "Syslog format" without the `<133>` part. The
   output must show rule 100211 and the fields `event.action` and
   `source.ip`.

4. Restart the manager:

   ```sh
   systemctl restart wazuh-manager
   ```

### Rules

| Rule ID | Match | Level | MITRE ATT&CK |
|---------|-------|-------|--------------|
| 100200 | any serpent syslog message | 3 | |
| 100201 | any serpent event in JSON input (`observer.product` is `serpent`) | 3 | |
| 100210 | `event.kind` is `alert` | 8 | |
| 100211 | `event.action` is `ext_scan` | 10 | T1595 Active Scanning |
| 100212 | `event.action` is `brute_force` | 10 | T1110 Brute Force |
| 100213 | `event.action` is `feed_match` | 12 | |
| 100220 | `event.action` is `heartbeat` | 3 | |

Rule 100201 is for JSON input that has no syslog header, for example an
NDJSON file that a Wazuh agent reads with `log_format` `json`.

### Missing heartbeat

Wazuh rules match events that arrive. A rule cannot match an event that
does not arrive. Thus the rules file has no rule for a missing heartbeat.
Rule 100220 stores each heartbeat as an alert in the Wazuh indexer, so
you can use a monitor in the indexer:

1. In the Wazuh dashboard, open **Alerting** and make a per query
   monitor on the `wazuh-alerts-*` index.
2. Use this query. Set the time range to three heartbeat intervals.

   ```json
   {
     "size": 0,
     "query": {
       "bool": {
         "filter": [
           { "term": { "rule.id": "100220" } },
           { "term": { "data.observer.hostname": "router" } },
           { "range": { "timestamp": { "gte": "now-15m" } } }
         ]
       }
     }
   }
   ```

3. Add a trigger with the condition
   `ctx.results[0].hits.total.value == 0`.

Make one monitor for each router, or use a bucket monitor on
`data.observer.hostname`.

## Other SIEMs

Each SIEM must do two steps:

1. Remove the syslog header. The JSON starts after the seventh space.
   For NDJSON files, there is no header.
2. Parse the rest as JSON. Keep the field names: they are ECS names.

Elastic and OpenSearch can use the fields with no mapping change. Splunk,
Graylog, and other tools can extract the JSON with their JSON parser.
