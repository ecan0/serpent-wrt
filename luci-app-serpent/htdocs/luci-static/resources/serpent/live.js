'use strict';
'require baseclass';

/*
	Helpers for the live part of the Status page. The page keeps a ring of
	rate points for the last 5 minutes in the browser. The router stores
	nothing. Times are performance.now() values in milliseconds.
*/

const WINDOW_MS = 300000;
// A poll later than this after the previous one gives a gap, not a rate.
const MAX_GAP_MS = 6000;

const RATES = [
	[ 'packets', _('Packets/s') ],
	[ 'events', _('Events/s') ],
	[ 'parse_errors', _('Parse errors/s') ]
];

const SVG_NS = 'http://www.w3.org/2000/svg';
const GRAPH_W = 150;
const GRAPH_H = 32;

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

/*
	path returns the SVG path data for key. Each null value ends a line, and
	the next value starts a new one. The highest value in the window is the
	top of the graph.
*/
function path(ring, key, now) {
	const max = Math.max(1, ...ring.map((p) => p[key] == null ? 0 : p[key]));
	const start = now - WINDOW_MS;
	let d = '';
	let pen = false;
	ring.forEach((p) => {
		const v = p[key];
		if (v == null) {
			pen = false;
			return;
		}
		const x = ((p.t - start) / WINDOW_MS * GRAPH_W).toFixed(1);
		const y = (GRAPH_H - 1 - v / max * (GRAPH_H - 2)).toFixed(1);
		d += `${pen ? 'L' : 'M'}${x} ${y} `;
		pen = true;
	});
	return d.trim();
}

/* sparkline returns a static SVG graph of key in ring. It is not animated. */
function sparkline(ring, key, now, label) {
	const svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('width', String(GRAPH_W));
	svg.setAttribute('height', String(GRAPH_H));
	svg.setAttribute('viewBox', `0 0 ${GRAPH_W} ${GRAPH_H}`);
	svg.setAttribute('role', 'img');
	svg.setAttribute('aria-label', label);

	const title = document.createElementNS(SVG_NS, 'title');
	title.textContent = label;
	svg.appendChild(title);

	// A faint base line shows the extent of the window before data arrives.
	const axis = document.createElementNS(SVG_NS, 'path');
	axis.setAttribute('d', `M0 ${GRAPH_H - 0.5} H${GRAPH_W}`);
	axis.setAttribute('stroke', 'currentColor');
	axis.setAttribute('stroke-opacity', '0.25');
	axis.setAttribute('stroke-width', '1');
	svg.appendChild(axis);

	const line = document.createElementNS(SVG_NS, 'path');
	line.setAttribute('d', path(ring, key, now));
	line.setAttribute('fill', 'none');
	line.setAttribute('stroke', 'currentColor');
	line.setAttribute('stroke-width', '1');
	svg.appendChild(line);

	return svg;
}

function formatRate(v) {
	if (v == null)
		return '-';
	return v < 10 ? v.toFixed(1) : String(Math.round(v));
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
	path,
	sparkline,
	formatRate,
	formatBytes
});
