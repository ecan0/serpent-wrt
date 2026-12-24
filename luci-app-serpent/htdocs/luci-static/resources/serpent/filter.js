'use strict';
'require baseclass';

/*
	The filters for detections on the Status page. They work in the browser, on
	the log lines that the page already has. This file has no page elements.
*/

const HOUR_MS = 3600000;

/*
	parseNet reads an IPv4 or IPv6 address, or a subnet such as 198.51.100.0/24.
	It returns the address bits, the prefix length, and the number of bits of
	the family, or null when text is not an address.
*/
function parseNet(text) {
	const [ , ip, len ] = /^([0-9a-f.:]+)(?:\/(\d{1,3}))?$/i.exec(text.trim()) || [];
	if (!ip)
		return null;

	let parts, width;
	if (ip.includes(':')) {
		const halves = ip.split('::');
		if (halves.length > 2)
			return null;
		const [ head, tail ] = halves.map((h) => h ? h.split(':') : []);
		if (tail) {
			const zeros = 8 - head.length - tail.length;
			if (zeros < 1)
				return null;
			parts = [ ...head, ...Array(zeros).fill('0'), ...tail ];
		}
		else {
			parts = head;
		}
		if (parts.length !== 8 || parts.some((p) => !/^[0-9a-f]{1,4}$/i.test(p)))
			return null;
		parts = parts.map((p) => parseInt(p, 16));
		width = 16;
	}
	else {
		parts = ip.split('.');
		if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255))
			return null;
		parts = parts.map(Number);
		width = 8;
	}

	const size = parts.length * width, bits = len == null ? size : Number(len);
	if (bits > size)
		return null;
	return { size, bits, n: parts.reduce((n, p) => n << BigInt(width) | BigInt(p), 0n) };
}

/* overlaps reports if one of the two subnets contains the other one. */
function overlaps(a, b) {
	if (!a || !b || a.size !== b.size)
		return false;
	const shift = BigInt(a.size - Math.min(a.bits, b.bits));
	return a.n >> shift === b.n >> shift;
}

/*
	record adds the values for the filters to a detection e of the page. A
	subnet scan has its network as the source.
*/
function record(e) {
	const { source = {}, destination = {}, serpent = {}, threat = {}, event } = e.ev;
	const src = serpent.source_prefix || source.ip;
	return {
		e, t: e.t, type: e.rule, src, net: parseNet(src || ''), dst: destination.ip,
		ports: new Set([ ...(serpent.ports || []), ...(destination.port ? [ destination.port ] : []) ].map(String)),
		device: e.rule === 'feed_out' ? src : null,
		lists: threat.indicator && threat.indicator.provider ? threat.indicator.provider.split(',') : [],
		tool: serpent.tool_hint, techniques: threat.technique ? threat.technique.id : [], severity: event.severity || 0
	};
}

// The official names of the techniques that serpent reports.
const TECHNIQUES = { T1595: 'Active Scanning', T1046: 'Network Service Discovery', T1110: 'Brute Force', T1071: 'Application Layer Protocol' };

const one = (v) => v ? [ v ] : [];

/*
	FIELDS holds the filters. test compares a record with the value of the
	filter. values gives the values of a record, for the choices. text gives the
	text of a value, when it is not the value.
*/
const FIELDS = {
	type: { label: _('Type'), test: (r, v) => r.type === v },
	hour: { label: _('Hour'), test: (r, v) => r.t >= v && r.t < v + HOUR_MS },
	source: { label: _('Source'), test: (r, v) => overlaps(r.net, parseNet(v)), values: (r) => one(r.src) },
	device: { label: _('Your device'), test: (r, v) => r.device === v, values: (r) => one(r.device) },
	destination: { label: _('Destination'), test: (r, v) => r.dst === v, values: (r) => one(r.dst) },
	port: { label: _('Port'), test: (r, v) => r.ports.has(v), values: (r) => [ ...r.ports ] },
	list: { label: _('Threat list'), test: (r, v) => r.lists.includes(v), values: (r) => r.lists },
	tool: { label: _('Scan tool'), test: (r, v) => r.tool === v, values: (r) => one(r.tool) },
	technique: { label: _('ATT&CK technique'), test: (r, v) => r.techniques.includes(v), values: (r) => r.techniques, text: (v) => TECHNIQUES[v] ? `${v} ${TECHNIQUES[v]}` : v },
	severity: { label: _('Severity'), test: (r, v) => r.severity >= Number(v), text: (v) => _('%s or higher').format(v) }
};

/* match reports if r passes each active filter. The filter with the name except does not count. */
function match(active, r, except) {
	return Object.entries(active).every(([ k, v ]) => k === except || FIELDS[k].test(r, v));
}

/*
	choices returns [ value, count ] for each value of one field, most frequent
	first. It counts the records that pass the other filters, so each choice
	gives a result. The active value stays in the list.
*/
function choices(records, active, field) {
	const rows = records.filter((r) => match(active, r, field)), n = new Map();
	if (active[field] != null)
		n.set(active[field], 0);

	if (field === 'severity') {
		// The lowest severity gives all detections, so it is not a choice.
		[ ...new Set(records.map((r) => r.severity)) ].sort((a, b) => a - b).slice(1)
			.forEach((v) => n.set(String(v), rows.filter((r) => r.severity >= v).length));
		return [ ...n ].filter(([ v, c ]) => c || v === active[field]).sort((a, b) => a[0] - b[0]);
	}
	rows.forEach((r) => FIELDS[field].values(r).forEach((v) => n.set(v, (n.get(v) || 0) + 1)));
	return [ ...n ].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], undefined, { numeric: true }));
}

return baseclass.extend({ HOUR_MS, FIELDS, parseNet, overlaps, record, match, choices });
