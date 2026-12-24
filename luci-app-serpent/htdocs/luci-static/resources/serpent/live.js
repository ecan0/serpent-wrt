'use strict';
'require baseclass';
'require serpent.common as common';
'require serpent.graph as graph';

/*
	Helpers for the live part of the Status page. The page keeps a ring of
	rate points for the last 5 minutes in the browser. The router stores
	nothing. Times are performance.now() values in milliseconds.
*/

const { el } = common;

const WINDOW_MS = 300000;
// A poll later than this after the previous one gives a gap, not a rate.
const MAX_GAP_MS = 6000;

// Each step of a graph is the mean of this time, so the line stays easy to read.
const STEP_MS = 5000;

const RATES = [
	[ 'packets', _('packets/s') ],
	[ 'events', _('events/s') ]
];

function gap(now) {
	const p = { t: now };
	RATES.forEach(([ k ]) => { p[k] = null; });
	return p;
}

/*
	sample makes the rate point for a status reply st at time now. base is the
	previous sample, or null. It returns the point and the new base. A rate is
	null (a gap) when there is no usable base: the daemon restarted, a counter
	went down, or the polls are too far apart.
*/
function sample(base, st, now) {
	if (!st || st.running === false)
		return { point: gap(now), base: null };

	const c = st.counters || {};
	const next = { t: now, started: st.started, c: {} };
	RATES.forEach(([ k ]) => { next.c[k] = Number(c[k]) || 0; });

	const dt = base ? now - base.t : 0;
	const ok = base && base.started === st.started && dt > 0 && dt <= MAX_GAP_MS &&
		RATES.every(([ k ]) => next.c[k] >= base.c[k]);
	if (!ok)
		return { point: gap(now), base: next };

	const point = { t: now };
	RATES.forEach(([ k ]) => { point[k] = (next.c[k] - base.c[k]) * 1000 / dt; });
	return { point, base: next };
}

/* push adds point to ring and removes the points older than the window. */
function push(ring, point, now) {
	ring.push(point);
	while (ring.length && ring[0].t < now - WINDOW_MS)
		ring.shift();
}

/* last returns the newest value of key in ring, or null. */
function last(ring, key) {
	return ring.length ? ring[ring.length - 1][key] : null;
}

/* steps returns the mean of key in each step of the window. A step with no rate is null. */
function steps(ring, key, now) {
	const n = WINDOW_MS / STEP_MS, end = Math.ceil(now / STEP_MS) * STEP_MS;
	const out = Array.from({ length: n }, () => ({ sum: 0, n: 0 }));
	ring.forEach((p) => {
		const step = out[n - 1 - Math.floor((end - p.t) / STEP_MS)];
		if (step && p[key] != null) {
			step.sum += p[key];
			step.n++;
		}
	});
	return out.map((s) => s.n ? s.sum / s.n : null);
}

/*
	rateGraph shows one rate: the value now, and a graph of the window with its
	scale. The value now is the newest step, so it is never above the scale.
*/
function rateGraph(ring, now, [ key, unit ]) {
	const values = steps(ring, key, now), max = Math.max(0, ...values);
	const all = graph.ticks(max), scale = [ 0, all[all.length - 1] ];
	const rate = formatRate(last(ring, key) == null ? null : values[values.length - 1]);
	const label = _('%s, last 5 minutes. Now %s. Highest %s.').format(unit, rate, formatRate(max));
	return el('div', { class: 'srp-rate' },
		el('div', { class: 'srp-now' }, el('b', {}, rate), el('span', { class: 'srp-dim' }, unit)),
		el('div', { class: 'srp-graph' }, graph.yAxis(scale),
			el('div', { class: 'srp-plot', role: 'img', 'aria-label': label }, graph.grid(scale), graph.area(values, scale[1])),
			el('div', { class: 'srp-x srp-dim', 'aria-hidden': 'true' }, el('span', { style: 'left: 0' }, common.ago(WINDOW_MS)), el('span', { style: 'left: 100%' }, _('now')))));
}

function formatRate(v) {
	if (v == null)
		return '-';
	return v < 10 ? v.toFixed(1) : common.count(Math.round(v));
}

function formatBytes(n) {
	if (!n)
		return '-';
	if (n < 1048576)
		return `${(n / 1024).toFixed(1)} KiB`;
	return `${(n / 1048576).toFixed(1)} MiB`;
}

return baseclass.extend({
	WINDOW_MS,
	MAX_GAP_MS,
	RATES,
	gap,
	sample,
	push,
	last,
	steps,
	rateGraph,
	formatBytes
});
