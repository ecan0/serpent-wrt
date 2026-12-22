'use strict';
'require view';
'require poll';
'require dom';
'require serpent.common as common';
'require serpent.live as live';
'require serpent.notify as notify';

const POLL_SECONDS = 2;
// Poll interval in a hidden tab, when notifications are on.
const HIDDEN_POLL_MS = 10000;
const LOG_LINES = 500;
const RECENT = 8;
const DAY_MS = 86400000;

document.head.appendChild(E('link', {
	rel: 'stylesheet',
	href: L.resource('serpent/serpent.css') + (L.env.resource_version ? `?v=${L.env.resource_version}` : '')
}));

// Children always go in an array: LuCI writes a bare string child as HTML.
const el = (tag, attrs, ...kids) => E(tag, attrs, kids.flat());
const dot = (color) => el('span', { class: 'srp-dot', style: `--c: ${color}`, 'aria-hidden': 'true' });
const mono = (text) => el('span', { class: 'srp-mono' }, text);

const LANES = [
	{ id: 'ext_scan', name: _('External scans'), color: 'var(--srp-scan)' },
	{ id: 'brute_force', name: _('Brute-force attempts'), color: 'var(--srp-warn)' },
	{ id: 'feed_in', name: _('Listed sources'), color: 'var(--srp-list-src)' },
	{ id: 'feed_out', name: _('Listed destinations'), color: 'var(--srp-fail)' }
];
const RULE_NAME = { ext_scan: _('External scan'), brute_force: _('Brute-force attempts'), feed_in: _('Listed source'), feed_out: _('Listed destination') };

const COUNTERS = [
	[ 'packets', _('Packets') ], [ 'ipv4', _('IPv4 packets') ], [ 'ipv6', _('IPv6 packets') ], [ 'other', _('Other packets') ],
	[ 'fragments', _('Fragments') ], [ 'parse_errors', _('Parse errors') ], [ 'events', _('Events to user space') ],
	[ 'ringbuf_drops', _('Ring buffer drops') ], [ 'rate_limited', _('Rate limited') ], [ 'global_capped', _('Global cap hits') ], [ 'feed_hits', _('Feed hits') ]
];
const PIPELINE = [
	[ 'observations', _('Observations') ], [ 'observations_dropped', _('Observations dropped') ], [ 'detections', _('Detections') ], [ 'events', _('Events') ],
	[ 'suppressed', _('Suppressed') ], [ 'open_windows', _('Open windows') ], [ 'tracked_keys', _('Tracked keys') ], [ 'feed_entries', _('Feed entries') ]
];

const wanFirst = (devices) => (devices || []).slice().sort((a, b) => (a.role === 'wan' ? 0 : 1) - (b.role === 'wan' ? 0 : 1));

function laneOf(ev) {
	const rule = ev.rule && ev.rule.name;
	if (rule !== 'feed_match')
		return rule;
	return ev.network && ev.network.direction === 'outbound' ? 'feed_out' : 'feed_in';
}

function ago(ms) {
	const m = Math.max(0, Math.round(ms / 60000));
	if (m < 1) return _('now');
	if (m < 60) return _('%d min ago').format(m);
	if (m < 1440) return _('%d h ago').format(Math.round(m / 60));
	return _('%d d ago').format(Math.round(m / 1440));
}

function uptime(started) {
	const m = Math.max(0, Math.floor((Date.now() - Date.parse(started)) / 60000));
	const d = Math.floor(m / 1440), h = Math.floor(m % 1440 / 60);
	return d ? _('%d d %d h').format(d, h) : _('%d h %d min').format(h, m % 60);
}

function note(color, title, text, href, action) {
	return el('div', { class: 'srp-note', style: `--c: ${color}`, role: 'status' },
		el('div', {}, el('strong', {}, title), el('p', {}, text)),
		href ? [ el('a', { class: 'btn cbi-button', href: L.url(href) }, action) ] : []);
}

/* rising returns how much a counter went up in the last 5 minutes. Old errors do not keep a warning. */
function rising(hist, key) {
	return hist.length ? hist[hist.length - 1][key] - hist[0][key] : 0;
}

/* contactNote names the LAN hosts that contacted a listed address. */
function contactNote(day) {
	const out = day.filter((e) => e.lane === 'feed_out');
	if (!out.length)
		return [];
	const hosts = [ ...new Set(out.map((e) => common.endpoint(e.ev.source))) ];
	return [ note('var(--srp-fail)', _('%s contacted an address on a threat list').format(hosts.join(', ')),
		_('Detections in the timeline below: %d. Check this device for malware.').format(out.length),
		'admin/services/serpent/detections', _('Show detections')) ];
}

function healthSection(st, hist, day) {
	const devices = wanFirst(st.devices);
	const up = devices.filter((d) => d.attached);
	const notes = [];
	let color = 'var(--srp-ok)';
	let title = _('Watching %s').format(up.map((d) => d.name).join(', '));

	if (st.running === false) {
		color = 'var(--srp-fail)';
		title = _('serpent is not running');
		notes.push(note(color, _('No detections until the service starts'), st.error || '', 'admin/system/startup', _('Open Startup')));
	}
	else if (!up.some((d) => d.role === 'wan')) {
		color = 'var(--srp-fail)';
		title = _('Not watching the internet side');
		notes.push(note(color, _('No WAN device is attached'), st.idle_reason || devices.map((d) => `${d.name}: ${d.error || ''}`).join('; '),
			'admin/services/serpent/settings', _('Open Settings')));
	}
	if (st.cgnat)
		notes.push(note('var(--srp-warn)', _('Internet scans cannot reach this router'),
			`${(st.notices || []).join(' ')} ${_('Detections show LAN and VPN activity only.')}`.trim()));
	devices.filter((d) => d.role !== 'wan' && !d.attached).forEach((d) => notes.push(note('var(--srp-warn)',
		_('LAN device %s is not attached').format(d.name), d.error || _('Check the LAN devices in Settings.'),
		'admin/services/serpent/settings', _('Open Settings'))));
	if (rising(hist, 'drops') > 0)
		notes.push(note('var(--srp-warn)', _('Some traffic was missed'),
			_('Records dropped in the last 5 minutes: %d. The router load is high.').format(rising(hist, 'drops'))));
	if (rising(hist, 'parse') > 0)
		notes.push(note('var(--srp-warn)', _('Some packets could not be read'),
			_('Parse errors in the last 5 minutes: %d. Diagnostics shows the check that failed.').format(rising(hist, 'parse'))));
	if (rising(hist, 'lost') > 0)
		notes.push(note('var(--srp-warn)', _('Some events were lost on the way to an output'),
			_('Events dropped in the last 5 minutes: %d. Check the syslog server.').format(rising(hist, 'lost')),
			'admin/services/serpent/settings', _('Open Settings')));
	(st.feeds || []).filter((f) => f.waiting_for_clock).forEach((f) => notes.push(note('var(--srp-warn)',
		_('Feed %s waits for the router clock').format(f.name), _('Set the time, for example with NTP.'), 'admin/system/system', _('Open System'))));
	(st.feeds || []).filter((f) => f.last_error).forEach((f) => notes.push(note('var(--srp-warn)',
		_('Feed %s did not update').format(f.name), f.last_error, 'admin/services/serpent/settings', _('Open Settings'))));
	(st.sinks || []).filter((s) => !s.ok).forEach((s) => notes.push(note('var(--srp-warn)',
		_('Output %s failed').format(s.name), s.last_error || '', 'admin/services/serpent/settings', _('Open Settings'))));
	if (notes.length && st.running !== false && color === 'var(--srp-ok)')
		color = 'var(--srp-warn)';

	return [
		el('div', { class: 'srp-health' }, dot(color), el('strong', {}, title),
			st.version ? [ el('span', { class: 'srp-dim' }, _('Detect only. Version %s, up %s.').format(st.version, uptime(st.started))) ] : []),
		...contactNote(day),
		...notes
	];
}

/*
	edgeSection draws the detections of the last 24 hours. since is the time of
	the oldest line that the page read, when that is later than 24 hours ago.
*/
function edgeSection(day, now, since) {
	const lane = (l) => {
		const hits = day.filter((e) => e.lane === l.id);
		return el('div', { class: 'srp-lane' },
			el('div', {}, dot(l.color), l.name, el('b', {}, String(hits.length))),
			el('div', { class: 'srp-track', role: 'img', 'aria-label': `${l.name}: ${hits.length}` }, hits.map((e) => el('span', {
				class: 'srp-mark', style: `--c: ${l.color}; left: min(${(100 - (now - e.t) / DAY_MS * 100).toFixed(2)}%, 100% - 2px)`,
				title: `${common.formatTime(e.ev['@timestamp'])}\n${e.ev.message || ''}`
			}))));
	};
	return el('div', { class: 'srp-card' },
		el('h3', {}, _('Last 24 hours at the router')),
		el('div', { class: 'srp-edge' },
			el('div', { class: 'srp-side srp-dim' }, _('From the internet')),
			LANES.slice(0, 3).map(lane),
			el('div', { class: 'srp-router' }, _('router')),
			el('div', { class: 'srp-side srp-dim' }, _('From your network')),
			lane(LANES[3]),
			el('div', { class: 'srp-axis srp-dim' }, [ _('24 h ago'), _('18 h'), _('12 h'), _('6 h'), _('now') ].map((t, i) =>
				el('span', { style: `left: ${i * 25}%` }, t)))),
		since ? [ el('p', { class: 'srp-dim' }, _('The page reads the newest %d log lines. They start %s.').format(LOG_LINES, ago(now - since))) ] : []);
}

/* what describes a detection from its fields, so the text does not repeat the addresses. */
function what(ev, lane) {
	const s = ev.serpent || {};
	const port = ev.destination && ev.destination.port;
	if (s.count)
		return _('Still active. More detections: %d').format(s.count);
	if (lane === 'ext_scan') {
		const text = s.source_prefix ? _('%d ports probed by %d sources').format(s.observations, s.sources) : _('%d ports probed').format(s.observations);
		return s.tool_hint ? _('%s, looks like %s').format(text, s.tool_hint) : text;
	}
	if (lane === 'brute_force')
		return s.targets > 1 ? _('port %d tried on %d hosts').format(port, s.targets) : _('%d attempts on port %d').format(s.observations, port);
	return ev.threat && ev.threat.indicator ? _('On the list %s').format(ev.threat.indicator.provider) : (ev.message || '-');
}

function recentSection(all, now) {
	const rows = all.slice(0, RECENT).map((e) => {
		const l = LANES.find((x) => x.id === e.lane) || LANES[0];
		const to = common.endpoint(e.ev.destination);
		return el('tr', {},
			el('td', { title: common.formatTime(e.ev['@timestamp']) }, ago(now - e.t)),
			el('td', { class: 'srp-rule' }, dot(l.color), RULE_NAME[e.lane] || common.ruleName(e.ev)),
			el('td', {}, mono(common.endpoint(e.ev.source)), to === '-' ? [] : [ ' \u2192 ', mono(to) ]),
			el('td', { title: e.ev.message || '' }, what(e.ev, e.lane)));
	});
	return el('div', { class: 'srp-card' },
		el('h3', {}, _('Recent detections')),
		rows.length
			? el('table', { class: 'srp-events' }, el('thead', {}, el('tr', {}, [ _('When'), _('Rule'), _('Source and destination'), _('What happened') ].map((h) => el('th', {}, h)))), el('tbody', {}, rows))
			: el('p', {}, _('Nothing detected yet. Run the selftest in Diagnostics to prove that detection works.')),
		el('p', { style: 'margin-top: 12px' }, el('a', { href: L.url('admin/services/serpent/detections') }, _('All detections'))));
}

function trafficSection(ring, now) {
	return el('div', { class: 'srp-card' }, el('h3', {}, _('Traffic, last 5 minutes')),
		ring.length && now - ring[0].t < live.WINDOW_MS - 5000 ? [ el('p', { class: 'srp-dim', style: 'margin-bottom: 10px' }, _('The graphs fill while this page is open.')) ] : [],
		[ [ 'packets', _('packets/s') ], [ 'events', _('events/s') ] ].map(([ k, l ]) => el('div', { class: 'srp-rate' },
			el('div', {}, el('b', {}, live.formatRate(live.last(ring, k))), el('span', { class: 'srp-dim' }, l)),
			live.sparkline(ring, k, now, l))));
}

function inputsSection(st) {
	const item = (color, name, state) => el('li', {}, dot(color), name, el('span', { class: 'srp-dim' }, state));
	return el('div', { class: 'srp-card' }, el('h3', {}, _('Devices and feeds')), el('ul', { class: 'srp-list' },
		wanFirst(st.devices).map((d) => item(d.attached ? 'var(--srp-ok)' : 'var(--srp-fail)', mono(d.name),
			d.attached ? (d.role === 'wan' ? _('WAN, attached') : _('LAN, attached')) : (d.error || _('not attached')))),
		(st.feeds || []).map((f) => item(f.last_error ? 'var(--srp-fail)' : f.from_cache || f.waiting_for_clock || !f.last_success ? 'var(--srp-warn)' : 'var(--srp-ok)', mono(f.name),
			f.waiting_for_clock ? _('waits for the clock') : f.from_cache ? _('%d entries, from cache').format(f.entries)
				: f.last_success ? _('%d entries, %s').format(f.entries, ago(Date.now() - Date.parse(f.last_success)))
					: f.last_error ? _('failed') : _('loading'))),
		(st.feeds || []).length ? [] : [ el('li', {}, dot('var(--srp-line)'), _('No feed is on'), el('a', { href: L.url('admin/services/serpent/settings') }, _('Choose feeds'))) ]));
}

function facts(rows) {
	return el('dl', { class: 'srp-facts' }, rows.map(([ k, v ]) => el('div', {}, el('dt', {}, k), el('dd', {}, String(v)))));
}

function diagSection(st) {
	const c = st.counters || {}, p = st.pipeline || {}, rt = st.runtime || {};
	const sites = Object.entries(c.parse_sites || {}).filter(([ , n ]) => n > 0).map(([ k, n ]) => `${k} ${n}`).join(', ');
	return [
		el('h3', {}, _('Kernel counters since start')), facts(COUNTERS.map(([ k, l ]) => [ l, c[k] || 0 ]).concat(sites ? [ [ _('Parse errors by check'), sites ] ] : [])),
		el('h3', {}, _('Pipeline')), facts(PIPELINE.map(([ k, l ]) => [ l, p[k] || 0 ])),
		el('h3', {}, _('Process')), facts([ [ _('Memory (RSS)'), live.formatBytes(rt.rss) ], [ _('Go heap'), live.formatBytes(rt.heap_alloc) ], [ _('Goroutines'), rt.goroutines || '-' ] ])
	];
}

function selftestSection() {
	const result = el('div', { role: 'status', 'aria-live': 'polite', style: 'margin-top: 10px' });
	const button = el('button', { class: 'btn cbi-button cbi-button-action', type: 'button' }, _('Run selftest'));
	button.addEventListener('click', () => {
		button.disabled = true;
		dom.content(result, [ _('Running selftest.') ]);
		common.callSelftest()
			.then((res) => dom.content(result, [ facts((res.checks || []).map((x) => [ x.name, `${x.status}: ${x.detail || ''}` ])) ]))
			.catch((err) => dom.content(result, [ _('The selftest did not run: ') + common.errorText(err) ]))
			.then(() => { button.disabled = false; });
	});
	return el('div', {}, el('h3', {}, _('Selftest')),
		el('p', { style: 'margin-bottom: 10px' }, _('Runs crafted packets through the kernel program. No device is attached and no traffic is sent.')),
		button, result);
}

/*
	newAlerts returns the alerts of reply that the page did not see before,
	newest first. Summaries are left out: they repeat an earlier alert. A reset
	reply holds old lines too, so there the time decides. seen is the time of the
	newest alert on the page.
*/
function newAlerts(reply, seen) {
	return common.alerts(reply.events).filter((ev) => !(ev.serpent && ev.serpent.count) &&
		(!reply.reset || Date.parse(ev['@timestamp']) > seen));
}

/*
	update redraws node only when key changed. When the focus is on a link in
	node, the same link gets the focus again after the redraw.
*/
function update(node, key, build) {
	if (node.dataset.key === key)
		return;
	const focus = node.contains(document.activeElement) ? document.activeElement.getAttribute('href') : null;
	dom.content(node, build());
	node.dataset.key = key;
	if (focus) {
		const link = [ ...node.querySelectorAll('a') ].find((a) => a.getAttribute('href') === focus);
		if (link)
			link.focus({ preventScroll: true });
	}
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () {
		return Promise.all([ common.callStatus(), common.callEventsSince(LOG_LINES, '') ]);
	},

	render: function (data) {
		const ring = [], hist = [], slot = {};
		let base = null, events = [], cursor = '', busy = false, loaded = false, hiddenTimer = null;
		const notifications = notify.control();
		[ 'error', 'health', 'edge', 'recent', 'traffic', 'inputs', 'diag' ].forEach((n) => { slot[n] = E('div', { class: 'srp-slot' }); });
		const split = el('div', { class: 'srp-split' }, slot.traffic, slot.inputs);

		const apply = (st, reply) => {
			const now = performance.now(), wall = Date.now(), m = Math.floor(wall / 60000), c = st.counters || {};
			if (loaded)
				notify.alerts(newAlerts(reply, Math.max(0, ...common.alerts(events).map((ev) => Date.parse(ev['@timestamp'])))));
			loaded = true;
			events = reply.reset || !cursor ? (reply.events || []) : events.concat(reply.events || []).slice(-LOG_LINES);
			cursor = reply.cursor || '';

			const r = live.sample(base, st, now);
			if (!base || (r.base && base.started !== r.base.started))
				hist.length = 0;
			base = r.base;
			live.push(ring, r.point, now);
			live.push(hist, {
				t: now,
				drops: (c.ringbuf_drops || 0) + ((st.pipeline || {}).observations_dropped || 0),
				parse: c.parse_errors || 0,
				lost: (st.sinks || []).reduce((n, s) => n + (s.dropped || 0), 0)
			}, now);

			const all = common.alerts(events).map((ev) => ({ ev, t: Date.parse(ev['@timestamp']), lane: laneOf(ev) }))
				.sort((a, b) => b.t - a.t);
			const day = all.filter((e) => wall - e.t < DAY_MS);
			const oldest = events.length >= LOG_LINES ? Date.parse(events[0]['@timestamp']) : 0;
			const since = wall - oldest < DAY_MS ? oldest : 0;
			update(slot.health, JSON.stringify([ cursor, m, rising(hist, 'drops'), rising(hist, 'parse'), rising(hist, 'lost'), st.running, st.error, st.version, st.started,
				st.cgnat, st.notices, st.devices, st.feeds, st.sinks, st.idle_reason ]), () => healthSection(st, hist, day));
			update(slot.edge, JSON.stringify([ cursor, m ]), () => [ edgeSection(day, wall, since) ]);
			update(slot.recent, JSON.stringify([ cursor, m ]), () => [ recentSection(all, wall) ]);

			// A stopped daemon has no rates, devices, or counters to show.
			split.hidden = st.running === false;
			dom.content(slot.diag, split.hidden ? [] : diagSection(st));
			if (split.hidden)
				return;
			dom.content(slot.traffic, [ trafficSection(ring, now) ]);
			update(slot.inputs, JSON.stringify([ m, st.devices, st.feeds ]), () => [ inputsSection(st) ]);
		};
		const refresh = () => {
			if (busy)
				return Promise.resolve();
			busy = true;
			return Promise.all([ common.callStatus(), common.callEventsSince(LOG_LINES, cursor) ])
				.then((res) => {
					dom.content(slot.error, []);
					apply(res[0], res[1]);
				})
				.catch((err) => {
					const now = performance.now();
					dom.content(slot.error, [ common.errorBox(_('Cannot read the sensor status: ') + common.errorText(err)) ]);
					// The health is unknown now, so do not leave the old one on the page.
					dom.content(slot.health, []);
					delete slot.health.dataset.key;
					live.push(ring, live.gap(now), now);
					base = null;
				})
				.finally(() => { busy = false; });
		};
		apply(data[0], data[1]);
		poll.add(refresh, POLL_SECONDS);

		// The LuCI poll loop runs in a hidden tab too. Stop it there. With
		// notifications on, a slower timer keeps reading. The first poll after a
		// pause shows a gap in the graphs.
		document.addEventListener('visibilitychange', () => {
			clearInterval(hiddenTimer);
			if (document.hidden) {
				poll.remove(refresh);
				if (notify.enabled())
					hiddenTimer = setInterval(refresh, HIDDEN_POLL_MS);
			}
			else {
				notifications.draw();
				refresh();
				poll.add(refresh, POLL_SECONDS);
			}
		});

		return el('div', { class: 'srp' }, slot.error, slot.health, slot.edge, slot.recent, notifications.node,
			split,
			el('details', { class: 'srp-card srp-diag' }, el('summary', {}, _('Diagnostics')), slot.diag, selftestSection()));
	}
});
