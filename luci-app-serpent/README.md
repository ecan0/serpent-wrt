# luci-app-serpent

LuCI pages for serpent. The pages are in Services > serpent. The package
depends on `serpent` (same version) and `luci-base`. It has no build step.

## Pages

| Page | Shows | Needs |
| --- | --- | --- |
| Status | What serpent watches, with one note for each problem and its action (a stopped daemon, detached devices, CGNAT, feed and output errors, and counters that rose in the last 5 minutes). A 24-hour timeline of detections, the last 8 detections, packet and event rates with graphs of the last 5 minutes, devices, and feeds. Diagnostics holds the counters, the process memory, and the selftest button. Refreshes every 2 seconds, and pauses when the tab is hidden. The user can turn on browser notifications for new alerts (see below). New detections come from an `events` cursor, so each refresh reads only the new lines. The graphs are kept in the browser only. | ubus `serpent` `status` and `events`. ubus `serpent` `selftest` (button). |
| Detections | Alerts and summaries, newest first. Summaries show a count; the Show ports button lists the ports. | ubus `serpent` `events`. |
| Audit | Audit checks with OK, Warning, or Info text. | ubus `serpent` `audit`. |
| Settings | General, detector, summary, feed, and syslog options. Save and Apply use the standard LuCI UCI flow. | UCI `serpent` read and write. |

The ACL group `luci-app-serpent` is in the `serpent` package, at
`/usr/share/rpcd/acl.d/serpent.json`.

## Notifications

The switch on the Status page is off by default, and the browser stores the
choice. The browser needs HTTPS (or `localhost`) for notifications. Without it,
the page shows the reason in place of the switch.

Notifications work while the Status page is open. In a hidden tab the page reads
new events every 10 seconds, and the browser can slow this to once a minute or
less. These reads keep the LuCI session active. For alerts at all times, use the
syslog output.

## Files

- `root/usr/share/luci/menu.d/luci-app-serpent.json`: menu and tabs.
- `htdocs/luci-static/resources/serpent/common.js`: ubus calls and shared
  helpers for the views.
- `htdocs/luci-static/resources/serpent/live.js`: rates and graphs for the
  Status page.
- `htdocs/luci-static/resources/serpent/notify.js`: browser notifications for
  new alerts.
- `htdocs/luci-static/resources/serpent/serpent.css`: styles of the Status page.
  Colors come from the theme variables, with fallbacks.
- `htdocs/luci-static/resources/view/serpent/`: the four pages.

## Translations

`po/templates/serpent.pot` lists every text in the pages and the menu. Write
each text as `_('text')` with a single-quoted literal. After you change a
text, run `make pot`. CI fails when the template is out of date. Translators
copy the template to `po/<language>/serpent.po`. The package does not ship
`po/`.

## Checks

- `node --check` on each JS file.
- `python3 -m json.tool` on each JSON file.
