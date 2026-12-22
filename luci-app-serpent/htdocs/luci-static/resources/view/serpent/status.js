'use strict';
'require view';
'require poll';
'require dom';
'require serpent.common as common';
'require serpent.live as live';

const POLL_SECONDS = 2;
const LOG_LINES = 100;
const RECENT = 10;

const COUNTERS = [
	[ 'packets', _('Packets') ],
	[ 'ipv4', _('IPv4 packets') ],
	[ 'ipv6', _('IPv6 packets') ],
	[ 'other', _('Other packets') ],
	[ 'fragments', _('Fragments') ],
	[ 'parse_errors', _('Parse errors') ],
	[ 'events', _('Events to user space') ],
	[ 'ringbuf_drops', _('Ring buffer drops') ],
	[ 'rate_limited', _('Rate limited') ],
	[ 'global_capped', _('Global cap hits') ],
	[ 'feed_hits', _('Feed hits') ]
];

const PIPELINE = [
	[ 'observations', _('Observations') ],
	[ 'observations_dropped', _('Observations dropped') ],
	[ 'detections', _('Detections') ],
	[ 'events', _('Events') ],
	[ 'suppressed', _('Suppressed') ],
	[ 'open_windows', _('Open windows') ],
	[ 'tracked_keys', _('Tracked keys') ],
	[ 'feed_entries', _('Feed entries') ]
];

/*
	assess returns the health state. It shows one state. Each warning in
	items has one reason and one action.
*/
function assess(st) {
	if (st.running === false) {
		return {
			kind: 'fail',
			label: _('Daemon not running'),
			items: [ {
				type: 'error',
				reason: st.error || _('serpent did not answer.'),
				action: _('Start the service with /etc/init.d/serpent start.')
			} ]
		};
	}

	const devices = st.devices || [];
	const wan = devices.filter((d) => d.role === 'wan');
	if (!wan.some((d) => d.attached)) {
		const reason = wan.length
			? wan.map((d) => `${d.name}: ${d.error || _('not attached')}`).join('; ')
			: (st.idle_reason || _('No WAN device is set.'));
		return {
			kind: 'fail',
			label: _('Sensor not attached to WAN'),
			items: [ {
				type: 'error',
				reason,
				action: _('Check the WAN zone and the device list in Settings, then save.')
			} ]
		};
	}

	const items = [];
	devices.filter((d) => d.role !== 'wan' && !d.attached).forEach((d) => items.push({
		type: 'warning',
		reason: `${_('LAN device')} ${d.name}: ${d.error || _('not attached')}`,
		action: _('Check the LAN device list in Settings.')
	}));

	const c = st.counters || {};
	if (c.ringbuf_drops)
		items.push({
			type: 'warning',
			reason: _('The ring buffer dropped %s events.').format(c.ringbuf_drops),
			action: _('Check the router load. The count stops rising when the load falls.')
		});
	if (c.parse_errors)
		items.push({
			type: 'warning',
			reason: _('%s packets could not be parsed.').format(c.parse_errors),
			action: _('Restart serpent if the count keeps rising.')
		});
	if (st.pipeline && st.pipeline.observations_dropped)
		items.push({
			type: 'warning',
			reason: _('%s observations were dropped.').format(st.pipeline.observations_dropped),
			action: _('Check the router load.')
		});

	(st.feeds || []).forEach((f) => {
		if (f.last_error)
			items.push({
				type: 'warning',
				reason: _('Feed %s did not update: %s').format(f.name, f.last_error),
				action: _('Check the router internet access. The last good list stays loaded.')
			});
		else if (f.waiting_for_clock)
			items.push({
				type: 'warning',
				reason: _('Feed %s waits for a valid clock.').format(f.name),
				action: _('Set the router clock, for example with NTP.')
			});
	});

	(st.sinks || []).forEach((s) => {
		if (!s.ok)
			items.push({
				type: 'warning',
				reason: _('Output %s failed: %s').format(s.name, s.last_error || _('unknown error')),
				action: _('Check the output settings. Syslog settings are in Settings.')
			});
		else if (s.dropped)
			items.push({
				type: 'warning',
				reason: _('Output %s dropped %s events.').format(s.name, s.dropped),
				action: _('Check the output path. Syslog settings are in Settings.')
			});
	});

	if (items.length)
		return { kind: 'warn', label: _('Degraded'), items };
	return { kind: 'ok', label: _('Sensor active'), items: [] };
}

function healthSection(st) {
	const health = assess(st);
	const children = [
		E('p', {}, [ common.label(health.kind, health.label), ' ', common.label('', _('Detect only')) ]),
		E('p', {}, _('serpent reports detections. Blocking comes in a later release.'))
	];
	if (st.version)
		children.push(E('p', {}, [ `${_('Version')} ${st.version}, ${_('started')} ${common.formatTime(st.started)}` ]));
	health.items.forEach((item) => children.push(E('div', { class: 'alert-message ' + item.type }, [
		E('p', {}, [ item.reason ]),
		E('p', {}, [ `${_('Action:')} ${item.action}` ])
	])));
	return E('div', { class: 'cbi-section' }, [ E('h3', {}, _('Health')), ...children ]);
}

/* liveSection shows the rates of the last poll, their graphs, and the process figures. */
function liveSection(st, ring, now) {
	const rt = st.runtime || {};
	const c = st.counters || {};
	const sites = Object.entries(c.parse_sites || {}).filter(([ , n ]) => n > 0)
		.map(([ name, n ]) => `${name}: ${n}`).join(', ');

	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Live')),
		E('p', {}, _('Rates from the last poll. The graphs show the last 5 minutes.')),
		common.table([ _('Rate'), _('Now'), _('Last 5 minutes') ], live.RATES.map(([ k, l ]) => common.row([
			l,
			live.formatRate(live.last(ring, k)),
			live.sparkline(ring, k, now, l)
		]))),
		E('h3', {}, _('Process')),
		common.table([ _('Item'), _('Value') ], [
			common.row([ _('Memory (RSS)'), live.formatBytes(rt.rss) ]),
			common.row([ _('Go heap'), live.formatBytes(rt.heap_alloc) ]),
			common.row([ _('Goroutines'), rt.goroutines != null ? String(rt.goroutines) : '-' ]),
			common.row([ _('Ring buffer drops'), String(c.ringbuf_drops || 0) ]),
			common.row([ _('Parse errors by check'), sites || _('none') ])
		])
	]);
}

function noticesSection(st, loaded) {
	const out = [];
	if (st.cgnat)
		out.push(E('div', { class: 'alert-message notice' }, [
			E('p', {}, _('Internet scans cannot reach this router. Detections show LAN and VPN activity only.')),
			...(st.notices || []).map((n) => E('p', {}, [ n ]))
		]));
	if (!loaded)
		out.push(E('div', { class: 'alert-message notice' }, [
			E('p', {}, _('No feed loaded. Feed matches are off.')),
			E('p', {}, [
				`${_('Action:')} `,
				E('a', { href: L.url('admin/services/serpent/settings') }, _('enable a feed in Settings'))
			])
		]));
	return out;
}

function countersSection(st) {
	const c = st.counters || {};
	const p = st.pipeline || {};
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Counters')),
		common.table([ _('Counter'), _('Value') ],
			COUNTERS.map(([ k, l ]) => common.row([ l, String(c[k]) ]))),
		E('h3', {}, _('Pipeline')),
		common.table([ _('Counter'), _('Value') ],
			PIPELINE.map(([ k, l ]) => common.row([ l, String(p[k]) ])))
	]);
}

function devicesSection(devices) {
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Devices')),
		common.table([ _('Device'), _('Role'), _('State'), _('Error') ], devices.map((d) => common.row([
			d.name,
			d.role === 'wan' ? 'WAN' : 'LAN',
			d.attached ? common.label('ok', _('Attached')) : common.label('fail', _('Not attached')),
			d.error || '-'
		])))
	]);
}

function feedsSection(feeds) {
	if (!feeds.length)
		return E('div', { class: 'cbi-section' }, [
			E('h3', {}, _('Feeds')),
			E('p', {}, _('No feed is enabled.'))
		]);
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Feeds')),
		common.table([ _('Feed'), _('Entries'), _('Last update'), _('State') ], feeds.map((f) => {
			let state;
			if (f.last_error)
				state = common.label('fail', _('Failed'));
			else if (f.waiting_for_clock)
				state = common.label('warn', _('Waiting for clock'));
			else if (f.from_cache)
				state = common.label('warn', _('From cache'));
			else
				state = common.label('ok', _('Loaded'));
			return common.row([
				f.name,
				String(f.entries),
				f.last_success ? common.formatTime(f.last_success) : _('never'),
				state
			]);
		}))
	]);
}

function recentSection(events) {
	const recent = common.alerts(events).slice(0, RECENT);
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Recent detections')),
		recent.length
			? common.table([ _('Time'), _('Rule'), _('Source'), _('Reason') ], recent.map((ev) => common.row([
				common.formatTime(ev['@timestamp']),
				common.ruleName(ev),
				common.endpoint(ev.source),
				ev.message || '-'
			])))
			: E('p', {}, _('No detections yet.')),
		E('p', {}, E('a', { href: L.url('admin/services/serpent/detections') }, _('All detections')))
	]);
}

/*
	update redraws slot only when key changed. A null key always redraws.
	Parts that do not change keep their elements, so the keyboard focus on a
	link stays where it is.
*/
function update(slot, key, build) {
	if (key !== null && slot.dataset.key === key)
		return;
	dom.content(slot, build());
	if (key === null)
		delete slot.dataset.key;
	else
		slot.dataset.key = key;
}

/* selftestSection holds the button. It is not redrawn by the poll. */
function selftestSection() {
	const result = E('div', { role: 'status', 'aria-live': 'polite' });
	const button = E('button', { class: 'cbi-button cbi-button-action', type: 'button' }, _('Run selftest'));

	const selftestResult = (res) => E('div', {}, [
		E('p', {}, res.failed
			? [ common.label('fail', _('Failed')), ' ', _('One check failed. Fix it and run the selftest again.') ]
			: [ common.label('ok', _('Passed')), ' ', _('All checks passed.') ]),
		common.table([ _('Check'), _('Result'), _('Detail') ], (res.checks || []).map((c) => common.row([
			c.name,
			c.status === 'ok' ? common.label('ok', _('OK')) : common.label('fail', _('Failed')),
			c.detail || '-'
		])))
	]);

	button.addEventListener('click', () => {
		button.disabled = true;
		dom.content(result, E('p', {}, _('Running selftest.')));
		common.callSelftest()
			.then((res) => dom.content(result, selftestResult(res)))
			.catch((err) => dom.content(result, common.errorBox(_('The selftest did not run: ') + common.errorText(err))))
			.then(() => { button.disabled = false; });
	});

	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, _('Selftest')),
		E('p', {}, _('Runs crafted packets through the kernel program. No device is attached and no traffic is sent.')),
		E('div', {}, button),
		result
	]);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () {
		return Promise.all([ common.callStatus(), common.callEventsSince(LOG_LINES, '') ]);
	},

	render: function (data) {
		const ring = [];
		let base = null;
		let events = [];
		let cursor = '';
		let busy = false;

		const slot = {};
		[ 'error', 'health', 'live', 'notices', 'counters', 'devices', 'feeds', 'recent' ]
			.forEach((name) => { slot[name] = E('div'); });

		const apply = (st, reply) => {
			const now = performance.now();

			reply = reply || {};
			events = reply.reset || !cursor
				? (reply.events || [])
				: events.concat(reply.events || []).slice(-LOG_LINES);
			cursor = reply.cursor || '';

			// A restart or a stopped daemon gives a gap in the graphs.
			const r = live.sample(base, st, now);
			base = r.base;
			live.push(ring, r.point, now);

			update(slot.health, JSON.stringify([ assess(st), st.version, st.started ]), () => healthSection(st));
			if (st.running === false) {
				[ 'live', 'notices', 'counters', 'devices', 'feeds', 'recent' ]
					.forEach((name) => update(slot[name], '', () => ''));
				return;
			}

			const loaded = (st.feeds || []).some((f) => f.entries > 0);
			update(slot.live, null, () => liveSection(st, ring, now));
			update(slot.notices, JSON.stringify([ st.cgnat, st.notices, loaded ]), () => noticesSection(st, loaded));
			update(slot.counters, null, () => countersSection(st));
			update(slot.devices, JSON.stringify(st.devices), () => devicesSection(st.devices || []));
			update(slot.feeds, JSON.stringify(st.feeds), () => feedsSection(st.feeds || []));
			update(slot.recent, cursor, () => recentSection(events));
		};

		const refresh = () => {
			if (busy)
				return Promise.resolve();
			busy = true;
			return Promise.all([ common.callStatus(), common.callEventsSince(LOG_LINES, cursor) ])
				.then((res) => {
					dom.content(slot.error, '');
					apply(res[0], res[1]);
				})
				.catch((err) => {
					const now = performance.now();
					dom.content(slot.error, common.errorBox(_('Cannot read the sensor status: ') + common.errorText(err)));
					live.push(ring, live.gap(now), now);
					base = null;
				})
				.finally(() => { busy = false; });
		};

		apply(data[0], data[1]);
		poll.add(refresh, POLL_SECONDS);

		// The LuCI poll loop runs in a hidden tab too. Stop it there. The first
		// poll after the pause shows a gap in the graphs.
		document.addEventListener('visibilitychange', () => {
			if (document.hidden) {
				poll.remove(refresh);
			}
			else {
				refresh();
				poll.add(refresh, POLL_SECONDS);
			}
		});

		return E('div', {}, [
			slot.error, slot.health, slot.live, slot.notices, slot.counters,
			slot.devices, slot.feeds, slot.recent, selftestSection()
		]);
	}
});
