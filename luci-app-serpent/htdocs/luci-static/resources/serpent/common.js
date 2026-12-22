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

const RULES = {
	ext_scan: _('External scan'),
	brute_force: _('Brute-force attempts'),
	feed_match: _('Feed match')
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

function ruleName(ev) {
	return ev.rule ? (RULES[ev.rule.name] || ev.rule.name) : '-';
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
	ruleName,
	alerts
});
