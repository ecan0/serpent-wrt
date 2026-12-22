'use strict';
'require baseclass';

/*
	Browser notifications for new alerts. They are off until the user turns
	them on, and they work only while the Status page is open. The choice is
	stored in this browser.
*/

const STORE_KEY = 'serpent.notifications';
// Only this many alerts are named in one notification.
const MAX_LINES = 3;

// Set when the browser has the interface but cannot show a notification from
// a page, for example Chrome on Android.
let failed = false;

/* blocked returns the reason why the browser cannot show notifications, or null. */
function blocked() {
	if (!window.isSecureContext)
		return _('Browser notifications need HTTPS. Open LuCI with an https:// address to use them.');
	if (failed || !('Notification' in window))
		return _('This browser cannot show notifications from a page.');
	if (Notification.permission === 'denied')
		return _('Notifications are blocked for this site. Allow them in the site settings of the browser.');
	return null;
}

function wanted() {
	try {
		return localStorage.getItem(STORE_KEY) === '1';
	}
	catch (e) {
		return false;
	}
}

function store(on) {
	try {
		localStorage.setItem(STORE_KEY, on ? '1' : '0');
	}
	catch (e) {
		// The browser blocks storage for this site, so the choice cannot be kept.
	}
}

/* enabled reports whether new alerts give a notification now. */
function enabled() {
	return !blocked() && Notification.permission === 'granted' && wanted();
}

function send(title, body) {
	try {
		// One tag: a new notification takes the place of the old one, also when
		// the page is open in two tabs.
		const n = new Notification(title, { body, tag: 'serpent-alert', renotify: true });
		n.onclick = () => {
			window.focus();
			n.close();
		};
	}
	catch (e) {
		failed = true;
	}
}

/* alerts shows one notification for the new alerts, newest first. */
function alerts(list) {
	if (!list.length || !enabled())
		return;
	const lines = list.slice(0, MAX_LINES).map((ev) => ev.message || '-');
	if (list.length > MAX_LINES)
		lines.push(_('and %d more').format(list.length - MAX_LINES));
	send(list.length === 1 ? _('serpent: new alert') : _('serpent: %d new alerts').format(list.length), lines.join('\n'));
}

/* control returns the switch, or the reason why there is no switch. */
function control() {
	const box = E('div', { class: 'srp-notify' });
	const draw = () => {
		const reason = blocked();
		if (reason) {
			box.replaceChildren(E('span', { class: 'srp-dim' }, [ reason ]));
			return;
		}
		const input = E('input', { type: 'checkbox', id: 'serpent-notify' });
		input.checked = enabled();
		input.addEventListener('change', () => {
			store(input.checked);
			if (!input.checked || Notification.permission === 'granted')
				return;
			Notification.requestPermission().then(() => {
				store(Notification.permission === 'granted');
				draw();
			});
		});
		box.replaceChildren(input, E('label', { for: 'serpent-notify' }, [
			_('Notify me of new alerts while this page is open')
		]));
	};
	draw();
	return { node: box, draw };
}

return baseclass.extend({ enabled, alerts, control });
