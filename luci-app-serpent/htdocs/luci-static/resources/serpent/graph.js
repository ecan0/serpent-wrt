'use strict';
'require baseclass';
'require serpent.common as common';

/* Parts of a graph for the Status page: the scale, the lines, and a filled line. */

const { el } = common;
const SVG_NS = 'http://www.w3.org/2000/svg';

/* ticks returns 0 and up to 4 round steps. The last one is max or more. */
function ticks(max) {
	const need = Math.max(max, 1), power = 10 ** Math.floor(Math.log10(need / 4));
	const step = [ 1, 2, 5, 10 ].map((x) => x * power).find((s) => need / s <= 4);
	// The round removes the error of a binary fraction, for example 0.6000000000000001.
	return Array.from({ length: Math.ceil(need / step) + 1 }, (x, i) => Number((i * step).toFixed(3)));
}

const at = (v, values) => `bottom: ${v / values[values.length - 1] * 100}%`;

function yAxis(values) {
	return el('div', { class: 'srp-y srp-dim', 'aria-hidden': 'true' }, values.map((v) => el('span', { style: at(v, values) }, common.count(v))));
}

function grid(values) {
	return values.map((v) => el('span', { class: 'srp-grid', style: at(v, values) }));
}

/*
	area draws values as a filled line from zero to top. Each null value ends
	the line, and the next value starts a new one. The style sheet sets the size.
*/
function area(values, top) {
	const svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 100 100');
	svg.setAttribute('preserveAspectRatio', 'none');
	svg.setAttribute('aria-hidden', 'true');

	const draw = (name, d) => {
		const path = document.createElementNS(SVG_NS, 'path');
		path.setAttribute('class', name);
		path.setAttribute('d', d);
		path.setAttribute('vector-effect', 'non-scaling-stroke');
		svg.appendChild(path);
	};
	const runs = [];
	values.forEach((v, i) => {
		if (v == null)
			return;
		if (i === 0 || values[i - 1] == null)
			runs.push([]);
		runs[runs.length - 1].push([ (i / (values.length - 1) * 100).toFixed(2), (100 - v / top * 100).toFixed(2) ]);
	});
	runs.forEach((run) => {
		const line = run.map((p) => p.join(' ')).join('L');
		draw('srp-area', `M${run[0][0]} 100L${line}L${run[run.length - 1][0]} 100Z`);
		draw('srp-stroke', `M${line}`);
	});
	return svg;
}

return baseclass.extend({ ticks, yAxis, grid, area });
