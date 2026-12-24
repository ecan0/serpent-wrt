'use strict';
'require view';
'require poll';
'require dom';
'require serpent.common as common';
'require serpent.explorer as explorer';
'require serpent.live as live';
'require serpent.notify as notify';

const POLL_SECONDS = 2;
// Poll interval in a hidden tab, when notifications are on.
const HIDDEN_POLL_MS = 10000;
const LOG_LINES = 500;
const DAY_MS = 86400000;

document.head.appendChild(E('link', {
	rel: 'stylesheet',
	href: L.resource('serpent/serpent.css') + (L.env.resource_version ? `?v=${L.env.resource_version}` : '')
}));

const { el, dot, mono, ago } = common;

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

function uptime(started) {
	const m = Math.max(0, Math.floor((Date.now() - Date.parse(started)) / 60000));
	const d = Math.floor(m / 1440), h = Math.floor(m % 1440 / 60);
	return d ? _('%d d %d h').format(d, h) : _('%d h %d min').format(h, m % 60);
}

/* note shows one problem. action is a page address, or a function for a button on this page. */
function note(color, title, text, action, label) {
	return el('div', { class: 'srp-note', style: `--c: ${color}`, role: 'status' },
		el('div', {}, el('strong', {}, title), el('p', {}, text)),
		typeof action === 'function' ? [ el('button', { class: 'btn cbi-button', type: 'button', 'data-k': 'action', click: action }, label) ]
			: action ? [ el('a', { class: 'btn cbi-button', href: L.url(action), 'data-k': action }, label) ] : []);
}

/* rising returns how much a counter went up in the last 5 minutes. Old errors do not keep a warning. */
function rising(hist, key) {
	return hist.length ? hist[hist.length - 1][key] - hist[0][key] : 0;
}

/* contactNote names the LAN hosts of contacts, the detections of traffic to a listed address. */
function contactNote(contacts, show) {
	const hosts = [ ...new Set(contacts.map((e) => common.endpoint(e.ev.source))) ];
	return note('var(--srp-fail)', _('%s contacted an address on a threat list').format(hosts.join(', ')),
		_('Detections in the last 24 hours: %d. Check for malware on each device named here.').format(contacts.length),
		show, _('Show these detections'));
}

function healthSection(st, hist, day, showContacts) {
	const devices = wanFirst(st.devices);
	const up = devices.filter((d) => d.attached);
	const contacts = day.filter((e) => e.rule === 'feed_out');
	const notes = [];
	let color = 'var(--srp-ok)';
	let title = _('Watching %s').format(up.map((d) => d.name).join(', '));
	let about = '';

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
	else if (contacts.length) {
		// The sensor works, but the page must not look as if all is well.
		color = 'var(--srp-fail)';
		about = `${title}. `;
		title = _('Check your devices');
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
			st.version ? [ el('span', { class: 'srp-dim' }, about + _('Detect only. Version %s, up %s.').format(st.version, uptime(st.started))) ] : []),
		...(contacts.length ? [ contactNote(contacts, showContacts) ] : []),
		...notes
	];
}

function trafficSection(ring, now) {
	return el('div', { class: 'srp-card' }, el('h3', {}, _('Traffic, last 5 minutes')),
		ring.length && now - ring[0].t < live.WINDOW_MS - 5000 ? [ el('p', { class: 'srp-dim', style: 'margin-bottom: 10px' }, _('The graphs fill while this page is open.')) ] : [],
		live.RATES.map((r) => live.rateGraph(ring, now, r)));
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
		(st.feeds || []).length ? [] : [ el('li', {}, dot('var(--srp-line)'), _('No feed is on'), el('a', { href: L.url('admin/services/serpent/settings'), 'data-k': 'feeds' }, _('Choose feeds'))) ]));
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

/* update redraws node only when key changed. */
function update(node, key, build) {
	if (node.dataset.key === key)
		return;
	common.fill(node, build());
	node.dataset.key = key;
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
		const notifications = notify.control(), detections = explorer.create();
		let drawn = '';
		[ 'error', 'health', 'traffic', 'inputs', 'diag' ].forEach((n) => { slot[n] = E('div', { class: 'srp-slot' }); });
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

			const all = common.alerts(events).map((ev) => ({ ev, t: Date.parse(ev['@timestamp']), rule: common.ruleId(ev) }))
				.sort((a, b) => b.t - a.t);
			const day = all.filter((e) => wall - e.t < DAY_MS);
			const oldest = events.length >= LOG_LINES ? Date.parse(events[0]['@timestamp']) : 0;
			const since = wall - oldest < DAY_MS ? oldest : 0;
			update(slot.health, JSON.stringify([ cursor, m, rising(hist, 'drops'), rising(hist, 'parse'), rising(hist, 'lost'), st.running, st.error, st.version, st.started,
				st.cgnat, st.notices, st.devices, st.feeds, st.sinks, st.idle_reason ]), () => healthSection(st, hist, day, detections.showContacts));
			// A stopped daemon does not tell which feeds are on.
			const feedsOff = st.running !== false && !(st.feeds || []).length, key = JSON.stringify([ cursor, m, feedsOff ]);
			if (drawn !== key)
				detections.draw({ all, day, now: wall, since, lines: LOG_LINES, feedsOff });
			drawn = key;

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

		// On a phone the list comes before the traffic, in this order.
		return el('div', { class: 'srp' }, slot.error, slot.health, detections.bar, detections.form,
			el('div', { class: 'srp-top' }, detections.chart, detections.list, split), notifications.node,
			el('details', { class: 'srp-card srp-diag' }, el('summary', {}, _('Diagnostics')), slot.diag, selftestSection()));
	}
});
