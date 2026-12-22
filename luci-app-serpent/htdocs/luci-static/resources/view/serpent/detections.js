'use strict';
'require view';
'require dom';
'require serpent.common as common';

const LIMIT = 500;

function portDetails(s) {
	return [
		E('div', {}, [ `${_('Ports')}: ${(s.ports || []).join(', ') || '-'}` ]),
		E('div', {}, [ `${_('Destination addresses')}: ${s.targets || 0}` ]),
		E('div', {}, [ `${_('Window')}: ${s.window_seconds || 0} ${_('seconds')}` ]),
		E('div', {}, [ `${_('Interface')}: ${s.interface || '-'}` ])
	];
}

/* detectionRows returns the row of one alert, and the details row of a summary. */
function detectionRows(ev) {
	const count = ev.serpent && ev.serpent.observations;
	let port = ev.destination && ev.destination.port ? String(ev.destination.port) : '-';
	const rows = [];

	if (count) {
		const toggle = E('button', { class: 'cbi-button', type: 'button', 'aria-expanded': 'false' }, _('Show ports'));
		const details = E('tr', { class: 'tr', style: 'display: none' },
			E('td', { class: 'td', colspan: 6 }, portDetails(ev.serpent)));

		toggle.addEventListener('click', () => {
			const open = details.style.display === 'none';
			details.style.display = open ? '' : 'none';
			toggle.setAttribute('aria-expanded', String(open));
			toggle.textContent = open ? _('Hide ports') : _('Show ports');
		});

		port = E('span', {}, [ `${count} ${_('observations')} `, toggle ]);
		rows.push(common.row([
			common.formatTime(ev['@timestamp']),
			common.ruleName(ev),
			common.endpoint(ev.source),
			common.endpoint(ev.destination),
			port,
			ev.message || '-'
		]), details);
		return rows;
	}

	rows.push(common.row([
		common.formatTime(ev['@timestamp']),
		common.ruleName(ev),
		common.endpoint(ev.source),
		common.endpoint(ev.destination),
		port,
		ev.message || '-'
	]));
	return rows;
}

function detections(events) {
	const alerts = common.alerts(events);
	if (!alerts.length)
		return E('p', {}, _('No detections in the last %s log entries.').format(LIMIT));

	const rows = [];
	alerts.forEach((ev) => rows.push(...detectionRows(ev)));
	return common.table([
		_('Time'), _('Rule'), _('Source'), _('Destination'), _('Port or count'), _('Reason')
	], rows);
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () {
		return common.callEvents(LIMIT);
	},

	render: function (events) {
		const body = E('div');
		const show = (evs) => dom.content(body, detections(evs));
		const refresh = () => common.callEvents(LIMIT)
			.then(show, (err) => dom.content(body, common.errorBox(_('Cannot read the detections: ') + common.errorText(err))));

		show(events);

		return E('div', {}, [
			E('p', {}, _('Alerts and summaries, newest first. Each row shows the reason. A summary counts the observations in its window; use Show ports for the ports.')),
			E('div', { class: 'cbi-section' }, [
				E('div', {}, E('button', { class: 'cbi-button cbi-button-action', type: 'button', click: refresh }, _('Refresh'))),
				body
			])
		]);
	}
});
