'use strict';
'require baseclass';
'require rpc';

/*
	Shared helpers for the serpent views. Every call goes through a ubus
	method of the serpent object. The pages never read files.
*/

/*
	Some themes show no focus ring on links or inputs. Add one inside the
	serpent views only, so keyboard users can see where they are.
*/
if (!document.getElementById('serpent-focus')) {
	document.head.appendChild(E('style', { id: 'serpent-focus' },
		'#view a:focus-visible, #view button:focus-visible, #view input:focus-visible, ' +
		'#view select:focus-visible, #view textarea:focus-visible, #view [tabindex]:focus-visible ' +
		'{ outline: 2px solid currentColor; outline-offset: 2px; }'));
}

const callStatus = rpc.declare({
	object: 'serpent',
	method: 'status',
	expect: { '': {} }
});

const callEvents = rpc.declare({
	object: 'serpent',
	method: 'events',
	params: [ 'limit' ],
	expect: { events: [] }
});

// callEventsSince returns { events, cursor, reset }. Give the cursor of the
// previous reply to get only the new events.
const callEventsSince = rpc.declare({
	object: 'serpent',
	method: 'events',
	params: [ 'limit', 'cursor' ],
	expect: { '': {} }
});

const callAudit = rpc.declare({
	object: 'serpent',
	method: 'audit',
	expect: { checks: [] }
});

const callSelftest = rpc.declare({
	object: 'serpent',
	method: 'selftest',
	expect: { '': {} }
});

// A feed match has two names: traffic from a listed address is background noise,
// but a device of the user that contacts one needs a check.
const RULES = {
	ext_scan: _('External scan'),
	brute_force: _('Brute-force attempts'),
	feed_in: _('Threat-list source'),
	feed_out: _('Threat-list contact')
};

// Themes name the red label differently, and in LuCI 25.12 Bootstrap and
// OpenWrt2020 have no red label class ("important" is blue). The fail label
// takes the theme's error color variable. The text label is always there.
const LABEL_CLASS = { ok: 'success', warn: 'warning', fail: 'danger error' };
const FAIL_STYLE = 'background: var(--error-color-medium, var(--danger-color, #c62828)); ' +
	'color: var(--on-error-color, #fff)';

/*
	formatTime shows an ECS timestamp in the router's time zone with its UTC
	offset. serpent writes the offset of the router, so the browser time zone
	is not used.
*/
function formatTime(ts) {
	const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$/.exec(ts || '');
	if (!m)
		return ts || '-';
	return `${m[1]} ${m[2]} UTC${m[3] === 'Z' ? '+00:00' : m[3]}`;
}

/*
	kids returns the children of an element as an array. LuCI writes a bare
	string child as HTML, and an array item as text. Feed servers and syslog
	servers control parts of the error texts, so text must never become HTML.
*/
function kids(c) {
	return Array.isArray(c) ? c : [ c ];
}

/* label prints a status with a text label. kind is ok, warn, fail, or "". */
function label(kind, text) {
	const attrs = { class: LABEL_CLASS[kind] ? 'label ' + LABEL_CLASS[kind] : 'label' };
	if (kind === 'fail')
		attrs.style = FAIL_STYLE;
	return E('span', attrs, kids(text));
}

// The wrapper scrolls sideways. "width: 0; min-width: 100%" stops the table's
// own width from widening the page in themes with flex layouts.
function table(head, rows) {
	return E('div', { style: 'overflow-x: auto; width: 0; min-width: 100%' }, E('table', { class: 'table' }, [
		E('tr', { class: 'tr table-titles' }, head.map((h) => E('th', { class: 'th' }, kids(h)))),
		...rows
	]));
}

function row(cells) {
	return E('tr', { class: 'tr' }, cells.map((c) => E('td', { class: 'td' }, kids(c))));
}

function errorBox(text) {
	return E('div', { class: 'alert-message error', role: 'alert' }, kids(text));
}

function errorText(err) {
	return (err && err.message) || String(err);
}

function endpoint(ep) {
	return ep ? (ep.ip || ep.address || '-') : '-';
}

/* ruleId returns the rule of ev. A feed match gives feed_in or feed_out. */
function ruleId(ev) {
	const rule = ev.rule && ev.rule.name;
	if (rule !== 'feed_match')
		return rule;
	return ev.network && ev.network.direction === 'outbound' ? 'feed_out' : 'feed_in';
}

function ruleName(ev) {
	const id = ruleId(ev);
	return RULES[id] || id || '-';
}

/* ago tells how long ago something happened, from a time in milliseconds. */
function ago(ms) {
	const m = Math.max(0, Math.round(ms / 60000));
	if (m < 1) return _('now');
	if (m < 60) return _('%d min ago').format(m);
	if (m < 1440) return _('%d h ago').format(Math.round(m / 60));
	return _('%d d ago').format(Math.round(m / 1440));
}

const NUMBER = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

/* count writes a number in the format of the browser language. */
const count = (n) => NUMBER.format(n);

// Children always go in an array: LuCI writes a bare string child as HTML.
const el = (tag, attrs, ...children) => E(tag, attrs, children.flat());
const dot = (color) => el('span', { class: 'srp-dot', style: `--c: ${color}`, 'aria-hidden': 'true' });
const mono = (text) => el('span', { class: 'srp-mono' }, text);

/*
	fill replaces the children of node. When the focus is on a control in node,
	the control with the same data-k gets it again after the change. data-row
	tells two controls with the same data-k apart.
*/
function fill(node, ...children) {
	const { k, row } = node.contains(document.activeElement) ? document.activeElement.dataset : {};
	node.replaceChildren(...children.flat());
	if (!k)
		return;
	const same = [ ...node.querySelectorAll('[data-k]') ].filter((x) => x.dataset.k === k);
	const next = same.find((x) => x.dataset.row === row) || same[0];
	if (next)
		next.focus({ preventScroll: true });
}

/* alerts returns the alert and summary events, newest first. */
function alerts(events) {
	return (events || []).filter((ev) => ev.event && ev.event.kind === 'alert').reverse();
}

return baseclass.extend({
	callStatus,
	callEvents,
	callEventsSince,
	callAudit,
	callSelftest,
	formatTime,
	label,
	table,
	row,
	errorBox,
	errorText,
	endpoint,
	ruleId,
	ruleName,
	ago,
	count,
	el,
	dot,
	mono,
	fill,
	alerts
});
