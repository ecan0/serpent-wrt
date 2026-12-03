'use strict';
'require view';
'require dom';
'require serpent.common as common';

const STATUS = {
	ok: [ 'ok', _('OK') ],
	warn: [ 'warn', _('Warning') ],
	info: [ '', _('Info') ]
};

function auditTable(checks) {
	return common.table([ _('Check'), _('Status'), _('Detail') ], checks.map((c) => {
		const [ kind, text ] = STATUS[c.status] || [ '', c.status ];
		return common.row([ c.name, common.label(kind, text), c.detail || '-' ]);
	}));
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function () {
		return common.callAudit();
	},

	render: function (checks) {
		const body = E('div');
		const show = (list) => dom.content(body, auditTable(list));
		const refresh = () => common.callAudit()
			.then(show, (err) => dom.content(body, common.errorBox(_('Cannot run the audit: ') + common.errorText(err))));

		show(checks);

		return E('div', {}, [
			E('p', {}, _('Checks the router setup for serpent. Each row shows OK, Warning, or Info, with the detail.')),
			E('div', { class: 'cbi-section' }, [
				E('div', {}, E('button', { class: 'cbi-button cbi-button-action', type: 'button', click: refresh }, _('Run audit again'))),
				body
			])
		]);
	}
});
