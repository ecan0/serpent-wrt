'use strict';
'require baseclass';
'require serpent.common as common';
'require serpent.filter as filter';
'require serpent.graph as graph';

/*
	The detections of the last 24 hours on the Status page: the filter bar, the
	graph with one bar for each hour, and the list. The filters work on the graph
	and on the list.
*/

const { el, dot, mono, fill, count } = common;
const { HOUR_MS, FIELDS } = filter;
const DAY_MS = 86400000;
const ROWS = 8;
// The scale of the graph is 4 or more, so one detection never fills it.
const MIN_SCALE = 4;
// A finger can miss a thin bar by this distance, in pixels.
const TOUCH_PX = 24;

/*
	The types of detections. The most important one is first, and is at the base
	of each bar, where heights are easy to compare.
*/
const TYPES = [
	{ id: 'feed_out', name: _('Threat-list contacts'), color: 'var(--srp-contact)' },
	{ id: 'brute_force', name: _('Brute-force attempts'), color: 'var(--srp-brute)' },
	{ id: 'feed_in', name: _('Threat-list sources'), color: 'var(--srp-list-src)' },
	{ id: 'ext_scan', name: _('External scans'), color: 'var(--srp-scan)' }
];
const typeOf = (id) => TYPES.find((t) => t.id === id) || TYPES[TYPES.length - 1];

// The first fields are always in the form. The other ones are in "More filters".
const FIRST = [ 'source', 'device', 'port', 'list' ];
const MORE = [ 'destination', 'tool', 'technique', 'severity' ];
const HINTS = {
	source: _('An address or a subnet, for example 198.51.100.0/24.'),
	port: _('For a scan of more than 32 ports, serpent lists 32 of them.'),
	tool: _('A guess from the packet headers.')
};

/* what describes a detection from its fields, so the text does not repeat the addresses. */
function what(ev, rule) {
	const s = ev.serpent || {};
	const port = ev.destination && ev.destination.port;
	// A summary tells about a past window, so the text must not say "still active".
	if (s.count)
		return _('Continued. More detections: %d').format(s.count);
	if (rule === 'ext_scan') {
		const text = s.source_prefix ? _('%d ports probed by %d sources').format(s.observations, s.sources) : _('%d ports probed').format(s.observations);
		return s.tool_hint ? _('%s, looks like %s').format(text, s.tool_hint) : text;
	}
	if (rule === 'brute_force')
		return s.targets > 1 ? _('port %d tried on %d hosts').format(port, s.targets) : _('%d attempts on port %d').format(s.observations, port);
	return ev.threat && ev.threat.indicator ? _('On the list %s').format(ev.threat.indicator.provider) : (ev.message || '-');
}

/* origin tells how many devices or sources made n detections of a type. */
function origin(type, n, from) {
	if (type.id === 'feed_out')
		return n === 1 ? _('detection from 1 device') : from === 1 ? _('detections from 1 device') : _('detections from %d devices').format(from);
	return n === 1 ? _('detection from 1 source') : from === 1 ? _('detections from 1 source') : _('detections from %d sources').format(from);
}

/* utcOffset returns the UTC offset of an ECS timestamp in milliseconds. */
function utcOffset(ts) {
	const m = /([+-])(\d{2}):(\d{2})$/.exec(ts || '');
	return m ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) * 60000 : 0;
}

/*
	followHeader keeps in --srp-top how much of the scroll area is below a fixed
	page header, so that bar goes below the header. The height of the header
	changes on a phone. Some themes scroll a box that starts below the header.
*/
function followHeader(bar) {
	// OpenWrt2020 has no header element.
	const header = document.querySelector('header, #menubar');
	if (!header)
		return;
	const observer = new ResizeObserver(() => {
		let box = bar.parentElement;
		while (box && box !== document.body && !/auto|scroll/.test(getComputedStyle(box).overflowY))
			box = box.parentElement;
		const top = box && box !== document.body ? box.getBoundingClientRect().top : 0;
		const fixed = /sticky|fixed/.test(getComputedStyle(header).position);
		document.documentElement.style.setProperty('--srp-top', `${fixed ? Math.max(0, header.offsetHeight - top) : 0}px`);
	});
	// The size of bar changes when it comes into the page.
	observer.observe(header);
	observer.observe(bar);
}

/*
	create makes the parts and returns them: bar, form, chart, and list. draw
	shows new data, and showContacts filters for threat-list contacts.
*/
function create() {
	let active = {}, showAll = false, data = null, records = [], offset = 0;

	// Times use the UTC offset that the router writes in the log, not the time zone of the browser.
	const inRouterTime = (options) => {
		const f = new Intl.DateTimeFormat(undefined, { timeZone: 'UTC', ...options });
		return (t) => f.format(t + offset);
	};
	const clock = inRouterTime({ hour: 'numeric', minute: '2-digit' }), hourName = inRouterTime({ hour: 'numeric' });
	const hourStart = (t) => Math.floor((t + offset) / HOUR_MS) * HOUR_MS - offset;
	const dayOf = (t) => Math.floor((t + offset) / DAY_MS);

	function hourText(t) {
		const from = clock(Math.max(t, data.now - DAY_MS)), to = t + HOUR_MS > data.now ? _('now') : clock(t + HOUR_MS);
		return (dayOf(t) < dayOf(data.now) ? _('yesterday, %s to %s') : _('%s to %s')).format(from, to);
	}
	function valueText(k, v) {
		if (k === 'type')
			return typeOf(v).name;
		if (k === 'hour')
			return hourText(v);
		return FIELDS[k].text ? FIELDS[k].text(v) : v;
	}

	/* set changes one filter. The value that is active now, or null, removes the filter. */
	function set(k, v) {
		if (v == null || active[k] === v)
			delete active[k];
		else
			active[k] = v;
		showAll = false;
		render();
	}

	/* sourceField is a text field, because a subnet is not in the list of choices. */
	function sourceField(id) {
		const list = el('datalist', { id: `${id}-list` });
		const error = el('small', { id: `${id}-error`, class: 'srp-error', role: 'alert' });
		const input = el('input', { id, name: 'source', type: 'text', list: list.id, autocomplete: 'off', spellcheck: 'false', placeholder: '198.51.100.86…', 'aria-describedby': `${id}-hint ${id}-error` });
		const check = (text) => {
			const bad = !!text && !filter.parseNet(text);
			input.setAttribute('aria-invalid', String(bad));
			error.textContent = bad ? _('This is not an address. Use for example 198.51.100.86 or 198.51.100.0/24.') : '';
			return !bad;
		};
		const apply = () => {
			const text = input.value.trim();
			if (check(text) && (active.source || '') !== text)
				set('source', text || null);
		};
		input.addEventListener('change', apply);
		// A choice from the list applies at once.
		input.addEventListener('input', () => {
			if (!input.value || [ ...list.options ].some((o) => o.value === input.value))
				apply();
		});
		return {
			nodes: [ input, list, error ],
			draw: (options) => {
				list.replaceChildren(...options.map(([ v, n ]) => el('option', { value: v, label: `${v} (${count(n)})` })));
				if (document.activeElement !== input) {
					input.value = active.source || '';
					check('');
				}
			}
		};
	}

	function selectField(id, k) {
		const input = el('select', { id, name: k, 'aria-describedby': HINTS[k] ? `${id}-hint` : null });
		let drawn = '';
		input.addEventListener('change', () => {
			delete active[k];
			set(k, input.value || null);
		});
		return {
			nodes: [ input ],
			// An unchanged list is not drawn again, because that closes an open list.
			draw: (options) => {
				const key = JSON.stringify([ options, active[k] ]);
				if (drawn === key)
					return;
				drawn = key;
				input.replaceChildren(el('option', { value: '' }, options.length ? _('Any') : _('None')),
					...options.map(([ v, n ]) => el('option', { value: v }, `${valueText(k, v)} (${count(n)})`)));
				input.value = active[k] || '';
				input.disabled = !options.length;
			}
		};
	}

	function field(k) {
		const id = `srp-filter-${k}`, control = k === 'source' ? sourceField(id) : selectField(id, k);
		return {
			node: el('div', { class: 'srp-field' }, el('label', { for: id }, FIELDS[k].label), control.nodes,
				HINTS[k] ? [ el('small', { id: `${id}-hint`, class: 'srp-dim' }, HINTS[k]) ] : []),
			draw: () => control.draw(filter.choices(records, active, k))
		};
	}

	// These parts stay in the page. A refresh changes only what is in them.
	const first = FIRST.map(field), more = MORE.map(field);
	const form = el('form', { class: 'srp-form', id: 'srp-filters', hidden: '', submit: (ev) => ev.preventDefault() },
		el('div', { class: 'srp-fields' }, first.map((f) => f.node)),
		el('details', {}, el('summary', {}, _('More filters')), el('div', { class: 'srp-fields' }, more.map((f) => f.node))));
	const toggle = el('button', { type: 'button', class: 'srp-toggle', 'aria-expanded': 'false', 'aria-controls': form.id, click: () => {
		form.hidden = !form.hidden;
		toggle.setAttribute('aria-expanded', String(!form.hidden));
		if (!form.hidden)
			form.scrollIntoView({ block: 'nearest' });
	} }, _('Filters'));
	const chips = el('div', { class: 'srp-chips' }), found = el('span', { class: 'srp-found', 'aria-live': 'polite' });
	const bar = el('section', { class: 'srp-bar', 'aria-label': _('Filters') }, toggle, chips, found);

	const title = el('h3', {}), tip = el('p', { class: 'srp-dim' }, _('Select a type or a bar to filter.'));
	const types = el('div', { class: 'srp-types' }), plot = el('div', { class: 'srp-graph' }), note = el('div', {});
	const chart = el('div', { class: 'srp-card srp-hours' }, el('div', { class: 'srp-title' }, title, tip), types, plot, note);
	const list = el('div', { class: 'srp-card srp-found-list', tabindex: '-1' });
	followHeader(bar);

	function drawChips() {
		const step = (n, name, sign) => {
			const to = active.hour + n * HOUR_MS, inside = to + HOUR_MS > data.now - DAY_MS && to <= data.now;
			return el('button', { type: 'button', 'data-k': `hour${n}`, 'aria-label': name, disabled: inside ? null : '', click: () => set('hour', to) }, sign);
		};
		const chip = (k) => {
			const text = `${FIELDS[k].label}: ${valueText(k, active[k])}`;
			return el('span', { class: 'srp-chip' },
				k === 'hour' ? [ step(-1, _('Previous hour'), '\u2039') ] : [],
				el('span', {}, text),
				k === 'hour' ? [ step(1, _('Next hour'), '\u203a') ] : [],
				el('button', { type: 'button', 'aria-label': _('Remove the filter %s').format(text), click: () => {
					set(k, null);
					toggle.focus({ preventScroll: true });
				} }, '\u00d7'));
		};
		const keys = Object.keys(active);
		fill(chips, keys.map(chip), keys.length ? [ el('button', { type: 'button', class: 'srp-clear', click: () => {
			active = {};
			showAll = false;
			render();
			toggle.focus({ preventScroll: true });
		} }, _('Clear filters')) ] : []);
	}

	function typeButton(type) {
		const mine = records.filter((r) => r.type === type.id), hits = mine.filter((r) => filter.match(active, r, 'type'));
		const n = hits.length, on = active.type === type.id;
		// With no feed, zero means "not checked". It must not look like a good result.
		const off = data.feedsOff && !mine.length && type.id.startsWith('feed');
		let text;
		if (off)
			text = _('No feed is on');
		// A filter can hide detections, so the text also gives the full number.
		else if (mine.length && Object.keys(active).some((k) => k !== 'type'))
			text = _('of %s match').format(count(mine.length));
		else if (n)
			text = origin(type, n, new Set(hits.map((r) => r.src)).size);
		else
			text = data.since ? _('none since %s').format(clock(data.since)) : _('none in 24 hours');
		return el('button', { type: 'button', 'data-k': type.id, class: n ? 'srp-type' : 'srp-type is-zero', 'aria-pressed': String(on), disabled: n || on ? null : '', click: () => set('type', type.id) },
			el('span', {}, dot(type.color), type.name), el('b', {}, off ? _('Off') : count(n)), el('small', { class: 'srp-dim' }, text));
	}

	/* hours counts the detections in each hour of the clock. The first hour and the last hour are not complete. */
	function hours() {
		const start = hourStart(data.now - DAY_MS), n = (hourStart(data.now) - start) / HOUR_MS + 1;
		const out = Array.from({ length: n }, (x, i) => ({ from: start + i * HOUR_MS, total: 0, n: {} }));
		records.filter((r) => filter.match(active, r, 'hour')).forEach((r) => {
			const h = out[Math.floor((r.t - start) / HOUR_MS)], id = typeOf(r.type).id;
			// The clock of the router can be ahead of the browser.
			if (!h)
				return;
			h.n[id] = (h.n[id] || 0) + 1;
			h.total++;
		});
		return out;
	}

	function drawPlot() {
		const all = hours(), full = all.filter((h) => h.total), left = (i) => `left: ${i / all.length * 100}%`;
		const ticks = graph.ticks(Math.max(MIN_SCALE, ...all.map((h) => h.total))), top = ticks[ticks.length - 1];
		// One bar is in the tab order. The arrow keys go to the other bars.
		const stop = full.find((h) => h.from === active.hour) || full[full.length - 1];
		const column = (h) => {
			const text = hourText(h.from), present = TYPES.filter((t) => h.n[t.id]), said = present.map((t) => `${t.name}: ${h.n[t.id]}`);
			if (!h.total)
				return el('span', { class: 'srp-col', 'data-tooltip': `${text}\n${_('No detections')}` });
			const on = active.hour === h.from;
			return el('button', { type: 'button', class: active.hour == null || on ? 'srp-col' : 'srp-col is-off', 'data-k': `h${h.from}`, tabindex: h === stop ? '0' : '-1', 'aria-pressed': String(on),
				'data-tooltip': [ text, ...said ].join('\n'), 'aria-label': [ text, ...said ].join('. '), click: () => set('hour', h.from) },
				present.map((t) => el('i', { style: `--c: ${t.color}; height: ${h.n[t.id] / top * 100}%` })));
		};
		fill(plot, graph.yAxis(ticks),
			el('div', { class: 'srp-plot', role: 'group', 'aria-label': _('Detections in each hour. Select an hour to filter the list.'), keydown: moveInPlot, click: selectNear },
				graph.grid(ticks),
				data.since ? [ el('span', { class: 'srp-nolog', style: `width: ${(data.since - all[0].from) / (all.length * HOUR_MS) * 100}%` }) ] : [],
				full.length ? all.map(column) : [ el('span', { class: 'srp-none srp-dim' }, Object.keys(active).length ? _('No detections match these filters') : _('No detections')) ]),
			el('div', { class: 'srp-x srp-dim', 'aria-hidden': 'true' },
				all.map((h, i) => new Date(h.from + offset).getUTCHours() % 6 === 0 && i < all.length - 2 ? el('span', { style: left(i) }, hourName(h.from)) : null).filter(Boolean),
				el('span', { style: 'left: 100%' }, _('now'))));
		fill(note, data.since ? [ el('p', { class: 'srp-dim' }, _('The page reads the newest %d log lines. They start %s.').format(data.lines, common.ago(data.now - data.since)), ' ', _('The striped part is older.')) ] : []);
	}

	const bars = () => [ ...plot.querySelectorAll('button.srp-col') ];

	/* selectNear selects the closest bar when a finger touches the space beside a thin bar. */
	function selectNear(ev) {
		if (ev.target.closest('button'))
			return;
		const near = bars().map((b) => {
			const r = b.getBoundingClientRect();
			return { b, far: Math.abs((r.left + r.right) / 2 - ev.clientX) };
		}).sort((a, b) => a.far - b.far)[0];
		if (near && near.far <= TOUCH_PX)
			near.b.click();
	}

	function moveInPlot(ev) {
		const all = bars(), at = all.indexOf(ev.target);
		const to = { ArrowLeft: at - 1, ArrowRight: at + 1, Home: 0, End: all.length - 1 }[ev.key];
		if (at < 0 || to == null)
			return;
		ev.preventDefault();
		if (!all[to])
			return;
		ev.target.tabIndex = -1;
		all[to].tabIndex = 0;
		all[to].focus();
	}

	function drawList() {
		const filtered = Object.keys(active).length > 0;
		// Without a filter, the list has the newest detections, also when they are older than 24 hours.
		const rows = filtered ? records.filter((r) => filter.match(active, r)).map((r) => r.e) : data.all;
		// When all traffic from outside goes to one address, a filter for it changes nothing.
		const inside = new Set(records.filter((r) => !r.device).map((r) => r.dst)).size;
		const address = (k, text, e) => {
			if (text === '-' || (k === 'destination' && e.rule !== 'feed_out' && inside < 2))
				return mono(text);
			const name = active[k] === text ? _('Remove this filter') : k === 'source' ? _('Show only this source') : _('Show only this destination');
			return el('button', { type: 'button', class: 'srp-pick srp-mono', 'data-k': `${k} ${text}`, 'data-row': e.t, title: name, click: () => set(k, text) }, text);
		};
		const row = (e) => {
			const from = (e.ev.serpent && e.ev.serpent.source_prefix) || common.endpoint(e.ev.source), to = common.endpoint(e.ev.destination);
			return el('tr', {},
				el('td', { title: common.formatTime(e.ev['@timestamp']) }, common.ago(data.now - e.t)),
				el('td', { class: 'srp-rule' }, dot(typeOf(e.rule).color), common.ruleName(e.ev)),
				el('td', {}, address('source', from, e), to === '-' ? [] : [ ' \u2192 ', address('destination', to, e) ]),
				el('td', { title: e.ev.message || '' }, what(e.ev, e.rule)));
		};
		const shown = filtered && showAll ? rows : rows.slice(0, ROWS);
		const empty = filtered ? _('No detections match these filters. Remove a filter to see more.')
			: _('Nothing detected yet. Run the selftest in Diagnostics to prove that detection works.');
		fill(list, el('h3', {}, filtered ? _('Detections that match the filters') : _('Recent detections')),
			rows.length
				? el('table', { class: 'srp-events' },
					el('thead', {}, el('tr', {}, [ _('When'), _('Rule'), _('Source and destination'), _('What happened') ].map((h) => el('th', {}, h)))),
					el('tbody', {}, shown.map(row)))
				: el('p', {}, empty),
			el('p', { class: 'srp-end' },
				filtered && rows.length > shown.length ? [ el('button', { type: 'button', class: 'btn cbi-button', 'data-k': 'all', click: () => {
					showAll = true;
					render();
				} }, _('Show all %s').format(count(rows.length))) ] : [],
				el('a', { href: L.url('admin/services/serpent/detections'), 'data-k': 'detections' }, _('All detections'))));
	}

	function render() {
		const filtered = Object.keys(active).length > 0;
		bar.hidden = tip.hidden = !records.length;
		if (!records.length)
			form.hidden = true;
		bar.classList.toggle('is-on', filtered);
		found.textContent = filtered ? _('%s of %s detections').format(count(records.filter((r) => filter.match(active, r)).length), count(records.length)) : '';
		// With a full log the page does not have 24 hours, so the title must not say so.
		if (data.since)
			title.textContent = (filtered ? _('Filtered detections in each hour since %s') : _('Detections in each hour since %s')).format(clock(data.since));
		else
			title.textContent = filtered ? _('Filtered detections in each hour, last 24 hours') : _('Detections in each hour, last 24 hours');
		first.concat(more).forEach((f) => f.draw());
		drawChips();
		fill(types, TYPES.map(typeButton));
		drawPlot();
		drawList();
	}

	return {
		bar, form, chart, list,

		/*
			draw shows next: all detections and those of the last day (newest
			first), the time now, the time since of the oldest line when the log is
			full, the number of lines that the page reads, and feedsOff.
		*/
		draw(next) {
			data = next;
			offset = utcOffset(next.all.length ? next.all[0].ev['@timestamp'] : '');
			records = next.day.map(filter.record);
			if (active.hour != null && active.hour + HOUR_MS <= next.now - DAY_MS)
				delete active.hour;
			render();
		},

		/* showContacts lists each threat-list contact, so each device is in the list. */
		showContacts() {
			active = { type: 'feed_out' };
			showAll = true;
			render();
			list.scrollIntoView({ block: 'start' });
			list.focus({ preventScroll: true });
		}
	};
}

return baseclass.extend({ create });
