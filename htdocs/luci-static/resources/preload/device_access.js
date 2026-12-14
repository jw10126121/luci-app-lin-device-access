'use strict';
'require baseclass';
'require rpc';
'require ui';

const id = 'device-access-pending';
const getPending = rpc.declare({ object: 'device_access', method: 'pending', expect: { count: 0 } });

// Policy changes need the plugin's validation and rollback, independent of LuCI's UCI queue.
return baseclass.extend({
	__init__() {
		document.addEventListener('luci-loaded', () => this.refresh());
		window.addEventListener('pageshow', event => {
			if (event.persisted)
				this.refresh();
		});
	},

	async refresh() {
		if (this.openView || !document.querySelector('#indicators'))
			return;
		const count = await L.resolveDefault(getPending(), 0);
		if (!this.openView)
			this.update(count);
	},

	update(count, openView, busy = false) {
		this.openView = openView;
		if (!count) {
			ui.hideIndicator(id);
			return;
		}
		if (!this.stylesheet) {
			this.stylesheet = E('link', { rel: 'stylesheet', href: L.resource('device-access-pending.css') });
			document.head.append(this.stylesheet);
		}
		const label = `联网控制待应用（${count} 步）`;
		const open = () => {
			if (this.openView)
				this.openView();
			else
				window.location.href = L.url('admin', 'control', 'device_access') + '#pending';
		};
		ui.showIndicator(id, label, open, busy ? 'inactive' : 'active');
		const indicator = document.querySelector(`#indicators [data-indicator="${id}"]`);
		if (!indicator)
			return false;
		indicator.inert = busy;
		indicator.dataset.count = count;
		indicator.setAttribute('aria-label', label);
		indicator.title = label;
		if (!indicator.hasAttribute('role')) {
			indicator.setAttribute('role', 'button');
			indicator.tabIndex = 0;
			indicator.addEventListener('keydown', event => {
				if (event.key === 'Enter' || event.key === ' ') {
					event.preventDefault();
					open();
				}
			});
		}
		return true;
	}
});
