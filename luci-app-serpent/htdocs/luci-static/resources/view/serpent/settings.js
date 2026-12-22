'use strict';
'require view';
'require form';
'require uci';
'require serpent.common';

const FEEDS = [
	[ 'spamhaus_drop_v4', _('Spamhaus DROP (IPv4)'),
		_('Free use. Credit The Spamhaus Project and keep its date and copyright text with the data. Fetch at most once per hour. Terms: https://www.spamhaus.org/drop/terms/') ],
	[ 'spamhaus_drop_v6', _('Spamhaus DROP (IPv6)'),
		_('Free use. Credit The Spamhaus Project and keep its date and copyright text with the data. Fetch at most once per hour. Terms: https://www.spamhaus.org/drop/terms/') ],
	[ 'feodo', _('abuse.ch Feodo Tracker'),
		_('CC0, under the abuse.ch fair use principles. Terms: https://abuse.ch/terms-of-use/') ],
	[ 'firehol_level1', _('FireHOL level1'),
		_('An aggregate of other lists. The terms of each upstream list apply. Terms: https://iplists.firehol.org/') ]
];

const FACILITIES = [
	'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron',
	'authpriv', 'ftp', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'
];

/* recheckSlowWindow checks the slow window again after a field that it depends on changed. */
function recheckSlowWindow(ev, section_id) {
	this.section.getUIElement(section_id, 'slow_window_seconds').triggerValidation();
}

return view.extend({
	load: function () {
		return uci.load('serpent');
	},

	render: function () {
		let m, s, o;

		m = new form.Map('serpent', _('serpent'),
			_('Set the sensor, the detectors, the feeds, and the syslog output. Every feed is off until you turn it on.'));

		s = m.section(form.NamedSection, 'main', 'serpent', _('General'));

		o = s.option(form.Flag, 'enabled', _('Enabled'), _('Run the sensor daemon.'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.ListValue, 'log_level', _('Log level'));
		[ 'debug', 'info', 'warn', 'error' ].forEach((v) => o.value(v));
		o.default = 'info';

		o = s.option(form.Value, 'wan_zone', _('WAN zone'),
			_('Firewall zone whose devices get the inbound sensor. A device list below overrides it.'));
		o.datatype = 'uciname';
		o.placeholder = 'wan';
		o.optional = true;

		o = s.option(form.DynamicList, 'device', _('WAN devices'),
			_('Network devices to attach to. Use this when the WAN zone does not match the device.'));
		o.datatype = 'netdevname';
		o.placeholder = 'pppoe-wan';

		o = s.option(form.Value, 'lan_zone', _('LAN zone'),
			_('Firewall zone for outbound feed matches. Leave empty to turn off the LAN check.'));
		o.datatype = 'uciname';
		o.placeholder = 'lan';
		o.optional = true;
		o.rmempty = false;

		o = s.option(form.DynamicList, 'lan_device', _('LAN devices'),
			_('Network devices for outbound feed matches. A device list overrides the LAN zone.'));
		o.datatype = 'netdevname';
		o.placeholder = 'br-lan';

		s = m.section(form.NamedSection, 'ext_scan', 'detector', _('External scan'),
			_('An alert when one source hits many ports in the window.'));

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'distinct_ports', _('Distinct ports'), _('Ports that one source must hit in the window. 2 to 256.'));
		o.datatype = 'range(2,256)';
		o.placeholder = '15';

		o = s.option(form.Value, 'window_seconds', _('Window (seconds)'));
		o.datatype = 'range(1,86400)';
		o.placeholder = '60';
		o.onchange = recheckSlowWindow;

		o = s.option(form.Value, 'slow_ports', _('Slow scan ports'),
			_('Ports that one source must hit in the slow window. 0 turns off the slow scan check. Maximum 64.'));
		o.datatype = 'or(0,range(2,64))';
		o.placeholder = '30';
		o.onchange = recheckSlowWindow;

		o = s.option(form.Value, 'slow_window_seconds', _('Slow window (seconds)'),
			_('Must be longer than the window.'));
		o.datatype = 'range(2,86400)';
		o.placeholder = '600';
		o.validate = function (section_id, value) {
			const get = (name, def) => Number(this.section.formvalue(section_id, name) || def);
			return get('slow_ports', 30) === 0 || Number(value || 600) > get('window_seconds', 60)
				? true : _('Must be longer than the window.');
		};

		o = s.option(form.Value, 'subnet_ports', _('Subnet scan ports'),
			_('Ports that two or more sources of one /24 (IPv4) or /48 (IPv6) network must hit on one address in the window. 0 turns off the subnet scan check. Maximum 64.'));
		o.datatype = 'or(0,range(2,64))';
		o.placeholder = '40';

		s = m.section(form.NamedSection, 'brute_force', 'detector', _('Brute-force attempts'),
			_('An alert when one source makes many attempts to one port, or tries the same port on several hosts, in the window.'));

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		o = s.option(form.Value, 'attempts', _('Attempts'), _('Attempts from one source in the window. 2 to 256.'));
		o.datatype = 'range(2,256)';
		o.placeholder = '20';

		o = s.option(form.Value, 'distinct_hosts', _('Distinct hosts'), _('Hosts that one source must reach in the window. 2 to 256.'));
		o.datatype = 'range(2,256)';
		o.placeholder = '5';

		o = s.option(form.Value, 'window_seconds', _('Window (seconds)'));
		o.datatype = 'range(1,86400)';
		o.placeholder = '60';

		s = m.section(form.NamedSection, 'feed_match', 'detector', _('Feed match'),
			_('An alert when a source or a destination is in a loaded feed.'));

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.rmempty = false;

		s = m.section(form.NamedSection, 'policy', 'policy', _('Summaries'),
			_('The first detection of a source makes an alert at once. Later detections in the window make one summary at its end.'));

		o = s.option(form.Value, 'summary_window_seconds', _('Summary window (seconds)'));
		o.datatype = 'range(1,86400)';
		o.placeholder = '300';

		o = s.option(form.DynamicList, 'suppress', _('Suppressed sources'),
			_('Addresses that never make an event, for example a monitoring service.'));
		o.datatype = 'ipaddr';
		o.placeholder = '198.51.100.10';

		FEEDS.forEach(([ name, title, note ]) => {
			s = m.section(form.NamedSection, name, 'feed', title, note);

			o = s.option(form.Flag, 'enabled', _('Enabled'), _('Load this list. Off by default.'));
			o.default = '0';
			o.rmempty = false;
		});

		s = m.section(form.NamedSection, 'syslog', 'sink', _('Syslog output'),
			_('Send events to a SIEM over syslog. Off by default.'));

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '0';
		o.rmempty = false;

		o = s.option(form.ListValue, 'protocol', _('Protocol'), _('udp, tcp, or tls.'));
		[ 'udp', 'tcp', 'tls' ].forEach((v) => o.value(v));
		o.default = 'udp';
		o.depends('enabled', '1');

		o = s.option(form.Value, 'address', _('Address'), _('Host and port of the syslog server.'));
		o.datatype = 'hostport';
		o.placeholder = 'siem.example.net:514';
		o.rmempty = false;
		o.depends('enabled', '1');

		o = s.option(form.Value, 'ca_file', _('CA file'),
			_('PEM file with the CA certificates for tls. Leave empty to use the system roots.'));
		o.placeholder = '/etc/ssl/certs/siem-ca.pem';
		o.optional = true;
		o.depends({ enabled: '1', protocol: 'tls' });

		o = s.option(form.ListValue, 'facility', _('Facility'));
		FACILITIES.forEach((v) => o.value(v));
		o.default = 'local0';
		o.depends('enabled', '1');

		o = s.option(form.ListValue, 'format', _('Message format'),
			_('Use BSD for Wazuh. It reads the program name in the header.'));
		o.value('rfc5424', _('RFC 5424 (standard)'));
		o.value('bsd', _('BSD (Wazuh)'));
		o.default = 'rfc5424';
		o.depends('enabled', '1');

		o = s.option(form.ListValue, 'framing', _('TCP framing'),
			_('Use line feed for Wazuh. Octet counting is the standard.'));
		o.value('octet-counting', _('Octet counting (standard)'));
		o.value('lf', _('Line feed (Wazuh)'));
		o.default = 'octet-counting';
		o.depends({ enabled: '1', protocol: 'tcp' });
		o.depends({ enabled: '1', protocol: 'tls' });

		o = s.option(form.ListValue, 'lan_identifiers', _('LAN addresses'),
			_('Change LAN addresses before an event leaves the router.'));
		o.value('none', _('Send as they are'));
		o.value('omit', _('Remove'));
		o.value('hash', _('Send a keyed hash'));
		o.default = 'hash';
		o.depends('enabled', '1');

		return m.render();
	}
});
