// Run from the project root with node --test tests/device-access.test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');

const source = readFileSync('htdocs/luci-static/resources/view/network/device_access.js', 'utf8');
const modelSource = readFileSync('htdocs/luci-static/resources/device_access_model.js', 'utf8');
const model = new Function('baseclass', modelSource)({ extend: methods => methods });
// Load the production helpers with just the LuCI globals they use.
const helpers = new Function('rpc', 'L', 'E', source.slice(0, source.indexOf('return view.extend(')) +
	'return { interfaceSubnets, deviceRows, planBindings, addressDetails, addressList };');
const { interfaceSubnets, deviceRows, planBindings, addressDetails, addressList } = helpers(
	{ declare() {} }, { toArray: value => value == null ? [] : [].concat(value) },
	(tag, attrs, children) => ({ tag, attrs, children }));

const mac = '02:00:00:00:00:01', other = '02:00:00:00:00:02';
const lan = { mac, zone: 'lan', ip: '192.168.0.90' };
const guest = { mac, zone: 'guest', ip: '192.168.9.145' };
const iface = (zone, address, mask) => ({ interface: zone, up: true, 'ipv4-address': [{ address, mask }] });
const subnets = interfaceSubnets({ interface: [iface('lan', '192.168.0.1', 24), iface('guest', '192.168.9.129', 25)] });
const snapshot = {
	subnets, hosts: [lan, guest], online: { [mac]: true }, connections: { [mac]: 'wireless' },
	addresses: { '192.168.0.101': mac, [guest.ip]: mac },
	leases: [{ macaddr: mac, ipaddr: '192.168.0.101' }, { macaddr: mac, ipaddr: guest.ip }]
};

function row(zone, overrides = {}) {
	const rows = deviceRows({ ...snapshot, zones: { [mac]: zone }, ...overrides }, []);
	assert.equal(rows.length, 1);
	return rows[0];
}

test('roaming keeps a single row and ignores observations from the previous bridge', () => {
	const main = row('lan');
	assert.equal(main.primary, '192.168.0.101');
	assert.equal(main.bindingIP, lan.ip);
	assert.ok(addressDetails(main).some(line => line.includes(guest.ip)));
	assert.deepEqual(addressDetails(main, subnets, main.currentZone), [
		'当前地址　192.168.0.101', '主网静态绑定　192.168.0.90'
	]);
	assert.equal(row('guest').primary, guest.ip);
	assert.equal(row('guest').bindingIP, guest.ip);
	assert.equal(row('guest', { hosts: [lan] }).bindingIP, '');
	assert.equal(row('').primary, '');
});

test('a previous reservation or lease does not establish a current IP', () => {
	const waiting = row('guest', { hosts: [lan], leases: [], addresses: { [lan.ip]: mac } });
	assert.equal(waiting.primary, '');
	assert.equal(addressList(waiting).children, '—');
	const offline = row('guest', { online: {}, addresses: {} });
	assert.equal(offline.current, '');
	assert.equal(offline.currentZone, '');
	assert.equal(offline.zone, 'guest');
	assert.equal(offline.lastIP, guest.ip);
	assert.equal(offline.primary, guest.ip);
});

function displayedIPs(device) {
	return addressList(device).children.map(line => {
		assert.equal(line.tag, 'span');
		assert.equal(line.attrs.click, undefined);
		return line.children;
	});
}

test('IPv4 lines show current or last IP followed by a distinct same-network binding', () => {
	assert.deepEqual(displayedIPs(row('lan')), ['192.168.0.101', lan.ip]);
	assert.deepEqual(displayedIPs(row('guest')), [guest.ip]);
	assert.deepEqual(displayedIPs(row('guest', { hosts: [lan] })), [guest.ip]);
	const offline = { online: {}, addresses: {} };
	assert.deepEqual(displayedIPs(row('lan', offline)), ['192.168.0.101', lan.ip]);
	assert.deepEqual(displayedIPs(row('guest', offline)), [guest.ip]);
	for (const online of [{}, snapshot.online]) {
		const onlyBinding = row('lan', { online, addresses: {}, leases: [] });
		assert.equal(onlyBinding.current, '');
		assert.deepEqual(displayedIPs(onlyBinding), [lan.ip]);
	}
});

test('cached addresses stay display-only and never follow a device onto another network', () => {
	const cached = '192.168.0.112', lastIPs = { [mac]: cached };
	const offline = { lastIPs, online: {}, addresses: {}, leases: [] };
	const device = row('lan', offline);
	assert.deepEqual(displayedIPs(device), [cached, lan.ip]);
	assert.equal(device.current, '');
	assert.equal(device.addresses.has(cached), false);
	assert.deepEqual(displayedIPs(row('lan', { ...offline, lastIPs: { [mac]: lan.ip } })), [lan.ip]);
	assert.deepEqual(displayedIPs(row('guest', offline)), [guest.ip]);
	assert.deepEqual(displayedIPs(row('lan', { lastIPs })), ['192.168.0.101', lan.ip]);
	assert.deepEqual(deviceRows({ ...snapshot, lastIPs, hosts: [], connections: {}, online: {}, addresses: {}, leases: [] }, []), []);
});

test('discovered device bindings follow the live connection and reject stale edits', () => {
	const binding = { ...guest, followConnection: true };
	const plan = device => planBindings([lan], [binding], [device], subnets, true);
	const hosts = [lan];
	assert.deepEqual(plan(row('guest', { hosts })), [{ target: undefined, values: { mac, ip: guest.ip } }]);
	for (const device of [row('lan', { hosts }), row('', { hosts }), row('guest', { hosts, online: {} })])
		assert.throws(() => plan(device), /接入网络/);
	assert.throws(() => planBindings([], [binding], [], subnets), /接入网络/);
	assert.throws(() => planBindings([], [{ ...binding, ip: lan.ip }], [row('guest')], subnets, true), /所选网段/);
	assert.equal(planBindings([], [{ ...lan, followConnection: true }], [row('lan')], subnets)[0].values.ip, lan.ip);
});

test('manual registration stays separate from naming a device or setting its rule', () => {
	const view = new Function('rpc', 'view', source)({ declare() {} }, { extend: methods => methods });
	view.manualMacs = new Set();
	view.records = { removed: {} };
	view.configureDevice(mac);
	assert.equal(view.manualMacs.has(mac), false);
	view.configureDevice(mac, true);
	view.configureDevice(mac);
	assert.equal(view.manualMacs.has(mac), true);
	assert.equal(planBindings([], [guest], [row('lan')], subnets, true)[0].values.ip, guest.ip);
});

test('one MAC may reserve disjoint subnets, including in the same pending batch', () => {
	assert.equal(planBindings([], [lan, guest], [], subnets, true).length, 2);
	assert.throws(() => planBindings([lan], [{ ...lan, ip: '192.168.0.91' }], [], subnets));
	assert.throws(() => planBindings([lan], [guest], [], subnets.slice(1), true));
	assert.throws(() => planBindings([], [guest, { ...guest, mac: other }], [], subnets, true));
	assert.throws(() => planBindings([], [lan], [{ mac: other, addresses: [lan.ip] }], subnets));
});

test('shared reservation rename requires an exact match and targets only that section', () => {
	const shared = { ...lan, '.name': 'shared', mac: [mac, other] };
	const edit = { ...lan, name: 'phone', replace: true };
	const devices = [{ mac: other, addresses: [lan.ip] }];
	assert.equal(planBindings([shared, guest], [edit], devices, subnets)[0].target, 'shared');
	assert.throws(() => planBindings([shared, guest], [lan], devices, subnets));
	assert.throws(() => planBindings([], [edit], [], subnets));
});

test('subnet checks use actual masks and reject ambiguous networks and reserved addresses', () => {
	for (const last of [127, 128, 129, 255])
		assert.throws(() => planBindings([], [{ ...guest, ip: `192.168.9.${last}` }], [], subnets, true));
	const overlap = interfaceSubnets({ interface: [iface('lan', '192.168.9.1', 24)] });
	assert.throws(() => planBindings([], [guest], [], subnets.concat(overlap), true));
	assert.throws(() => planBindings([], [{ ...guest, zone: 'lan' }], [], subnets));
});

// Capture the editor controls and callbacks without a browser or an active LuCI session.
function manualEditor(device, guestDHCP = true, manual = true) {
	const fields = {}, events = [];
	function element(tag, attrs, children) {
		const node = { ...attrs, textContent: children, classList: { toggle() {} }, replaceChildren() {},
			addEventListener(type, fn) { this[type] = fn; } };
		if (attrs?.id) fields[attrs.id] = node;
		if (attrs?.role) fields[attrs.role] = node;
		if (tag === 'form') fields.form = node;
		if (attrs?.type === 'submit') fields.save = node;
		return node;
	}
	const ui = { showModal() {}, hideModal() { events.push('close'); } };
	const view = new Function('rpc', 'view', 'E', 'ui', source)({ declare() {} }, { extend: methods => methods }, element, ui);
	Object.assign(view, {
		state: { guest_dhcp: guestDHCP }, devices: { subnets }, devicesByMac: new Map([[mac, device]]), editorHosts: [], operations: [],
		editorPolicy() {}, recordEdit(edit, binding) { this.operations.push(binding); }, resetEditor() { this.operations = []; },
		focusDeviceEditor() {}, refreshDevices() { events.push('refresh'); }
	});
	view.showDevicePolicy({ device: { ...device, manual } });
	return { view, fields, events, zone: fields['da-binding-zone'], ip: fields['da-device-ip'] };
}

test('manual editor follows live network, respects a switch and ignores offline history', () => {
	const { zone, ip } = manualEditor(row('guest'));
	assert.equal(zone.value, 'guest');
	assert.equal(ip.value, guest.ip);
	zone.value = 'lan';
	zone.change();
	assert.equal(zone.value, 'lan');
	assert.equal(ip.value, lan.ip);
	assert.equal(manualEditor(row('lan')).zone.value, 'lan');
	assert.equal(manualEditor(row('guest', { online: {} })).zone.value, 'lan');
});

test('a failed save preserves the form and a successful retry closes before refresh', async () => {
	const { view, fields, events, zone, ip } = manualEditor(row('guest', { hosts: [] }));
	fields['da-add-binding'].checked = true;
	ip.value = '192.168.9.161';
	const submit = () => fields.form.submit({ preventDefault() {} });
	let fail;
	view.saveEdits = onError => new Promise(resolve => {
		fail = () => { onError(new Error('保存失败')); resolve(false); };
	});
	const saving = submit();
	assert.equal(fields.save.textContent, '正在保存…');
	assert.equal(fields.save.disabled, true);
	fail();
	await saving;
	assert.deepEqual(events, []);
	assert.equal(fields.alert.textContent, '保存失败');
	assert.equal(fields.save.disabled, false);
	assert.equal(fields.form.inert, false);
	assert.equal(zone.value, 'guest');
	assert.equal(ip.value, '192.168.9.161');
	view.saveEdits = async () => true;
	await submit();
	assert.deepEqual(events, ['close', 'refresh']);
	assert.deepEqual(view.operations.map(({ zone, ip }) => [zone, ip]), [['guest', '192.168.9.161']]);
});

test('a delayed device refresh cannot undo a reset or a newer save', async () => {
	const view = new Function('rpc', 'view', source)({ declare() {} }, { extend: methods => methods });
	let finish;
	Object.assign(view, {
		devices: snapshot, refreshButton: {}, content: { isConnected: true }, working: false,
		readDevices: () => new Promise(resolve => { finish = resolve; }), scheduleOnlineRefresh() {}
	});
	const refreshing = view.refreshDevices();
	await Promise.resolve();
	const reset = view.devices = { ...snapshot, hosts: [] };
	finish(snapshot);
	await refreshing;
	assert.equal(view.devices, reset);
	assert.equal(view.refreshButton.disabled, false);
});

test('late online replies and errors cannot overwrite a newer device list', async () => {
	for (const fail of [false, true]) {
		const view = new Function('rpc', 'view', source)(
			{ declare: () => async () => null }, { extend: methods => methods });
		let finish;
		const response = new Promise((resolve, reject) => { finish = fail ? reject : resolve; });
		Object.assign(view, { devices: {}, content: { isConnected: true }, connectionError: { hidden: true },
			readConnections: () => response });
		const loading = view.refreshOnline();
		view.devices = { zones: { [mac]: 'guest' } };
		finish(fail ? new Error('timeout') : { zones: { [mac]: 'lan' } });
		await loading;
		assert.deepEqual(view.devices, { zones: { [mac]: 'guest' } });
		assert.equal(view.connectionError.hidden, true);
		assert.equal(view.onlineRequest, null);
	}
});

// Run the actual editor and staging logic against a LuCI session in memory.
function policySession() {
	const id = 'device_020000000001';
	const config = {
		main: { enabled: '1', mode: 'allow', revision: '12', backend: 'nft', whitelist: [other, mac] },
		[id]: { '.type': 'device', mac, hostname: 'old' }
	};
	const calls = [];
	const rpc = { declare: ({ method }) => async () => {
		calls.push(method);
		return { ok: true };
	} };
	const uci = {
		callLoad: async () => structuredClone(config), changes: async () => ({}),
		async callSet(pkg, section, values) {
			calls.push([pkg, section, values]);
			Object.assign(config[section], values);
		}
	};
	const view = new Function('rpc', 'view', 'uci', 'L', 'window', source)(rpc,
		{ extend: methods => methods }, uci, { toArray: value => [].concat(value ?? []) }, { clearTimeout() {} });
	Object.assign(view, { config: structuredClone(config), state: { revision: '12' }, setChanges() {} });
	view.resetEditor();
	return { view, calls, config, id, uci };
}

test('an unchanged editor with reordered MACs skips validation and UCI writes', async () => {
	const { view, calls } = policySession();
	await view.stage(view.editorPolicy(), []);
	assert.deepEqual(calls, []);
});

test('renaming a device stages its name and revision only, even after retry', async () => {
	const { view, calls, id } = policySession();
	view.records.names[mac] = 'new';
	await view.stage(view.editorPolicy(), []);
	await view.stage(view.editorPolicy(), []);
	assert.deepEqual(calls, ['validate', ['device_access', id, { hostname: 'new' }],
		['device_access', 'main', { revision: '13' }]]);
});

test('a requested rule repair can stage a revision even with identical settings', async () => {
	const { view, calls } = policySession();
	view.state.migration = true;
	await view.stage(view.editorPolicy(), []);
	assert.deepEqual(calls, ['validate', ['device_access', 'main', { revision: '13' }]]);
});

test('a newer revision in another session blocks an outdated editor before writing', async () => {
	const { view, calls, config } = policySession();
	config.main.revision = '13';
	view.mode = 'deny';
	await assert.rejects(view.stage(view.editorPolicy(), []), /配置已更新/);
	assert.deepEqual(calls, []);
});

test('pending policy and stale firewall do not show a green enabled status', () => {
	const view = new Function('rpc', 'view', source)({ declare() {} }, { extend: methods => methods });
	const status = { dataset: {} };
	Object.assign(view, { policyStatus: status, applyButton: {}, resetButton: {}, state: { enabled: true },
		operations: [], changes: {}, working: false, hasPending: false });
	view.updateFooter();
	assert.equal(status.dataset.tone, 'online');
	assert.equal(view.applyButton.disabled, true);
	view.changes.device_access = [['set', 'main', 'mode', 'deny']];
	view.updateFooter();
	assert.match(status.textContent, /待应用/);
	assert.equal(status.dataset.tone, 'unknown');
	view.changes = {};
	view.state.migration = true;
	view.updateFooter();
	assert.match(status.textContent, /重新应用/);
	assert.equal(status.dataset.tone, 'unknown');
	assert.equal(view.applyButton.disabled, false);
});

test('guest reservations require opt-in even for imports and renames, without hiding existing addresses', () => {
	const host = { ...guest, '.name': 'guestPhone' };
	for (const binding of [guest, { mac, ip: guest.ip }, { ...guest, replace: true, name: 'new' }])
		assert.throws(() => planBindings([host], [binding], [], subnets), /访客网 DHCP 静态绑定已关闭/);
	assert.equal(planBindings([host], [lan], [], subnets)[0].values.ip, lan.ip);
	assert.equal(row('guest').bindingIP, guest.ip);
	assert.equal(manualEditor(row('guest'), false).zone.value, 'lan');
	for (const enabled of [true, false]) {
		const { fields } = manualEditor(row('guest'), enabled, false);
		assert.equal(fields['da-add-binding'].disabled, !enabled);
	}
});

// Drive the real poller without waiting for browser timers or a live router.
function trafficView(sample) {
	const timers = new Map(), document = { hidden: false };
	let id = 0;
	const window = {
		setTimeout(fn, delay) { timers.set(++id, { fn, delay }); return id; },
		clearTimeout(key) { timers.delete(key); }
	};
	const rpc = { declare: config => config.method === 'traffic' ? sample : undefined };
	const view = new Function('rpc', 'view', 'window', 'document', 'model', source)(rpc, { extend: m => m }, window, document, model);
	Object.assign(view, { content: { isConnected: true }, trafficEnabled: true, trafficInterval: 2, updateRates() {} });
	view.resetTraffic();
	view.scheduleTraffic(0);
	function tick(delay) {
		const [key, task] = [...timers].find(([, timer]) => timer.delay === delay) ?? [];
		assert.ok(task, `missing ${delay}ms timer`);
		timers.delete(key);
		return task.fn();
	}
	return { view, document, timers, tick };
}

test('consecutive errors pause traffic, while a successful retry clears failures', async () => {
	let fail = true;
	const { view, tick, timers } = trafficView(async () => ({ ok: !fail, counters: {}, time: 1 }));
	await tick(0);
	await tick(2000);
	assert.equal(view.trafficPaused, false);
	fail = false;
	await tick(2000);
	assert.equal(view.trafficFailures, 0);
	fail = true;
	for (let i = 0; i < 3; i++) await tick(2000);
	assert.equal(view.trafficPaused, true);
	assert.equal(timers.size, 0);
	assert.equal(view.trafficSample, null);
	view.resetTraffic();
	view.scheduleTraffic(0);
	fail = false;
	await tick(0);
	assert.equal(view.trafficSample.time, 1);
});

test('hidden pages stop polling and a slow reply cannot overlap a retry or disable traffic', async () => {
	let finish, requests = 0;
	const { view, document, tick, timers } = trafficView(() => new Promise(resolve => { requests++; finish = resolve; }));
	document.hidden = true;
	view.scheduleTraffic(0);
	assert.equal(timers.size, 0);
	document.hidden = false;
	view.scheduleTraffic(0);
	const pending = tick(0);
	document.hidden = true;
	view.scheduleTraffic(0);
	document.hidden = false;
	view.scheduleTraffic(0);
	const resumed = tick(0);
	assert.equal(requests, 1);
	tick(8000);
	assert.equal(view.trafficPaused, false);
	tick(8000);
	assert.equal(view.trafficPaused, true);
	finish({ ok: true, enabled: false });
	await Promise.all([pending, resumed]);
	assert.equal(view.trafficEnabled, true);
	assert.equal(view.trafficRequest, null);
	assert.equal(timers.size, 0);
});

test('retry after a DHCP failure keeps the accepted policy and only adds the missing host', async () => {
	const { view, calls, config, uci } = policySession();
	view.records.names[mac] = 'new';
	uci.changes = async () => config.main.revision === '13' ? { device_access: [['set', 'main', 'revision', '13']] } : {};
	let attempts = 0;
	uci.callAdd = async () => {
		if (++attempts === 1) throw new Error('DHCP unavailable');
		return 'host1';
	};
	view.bindingPlan = async () => ({ devices: { hosts: [] }, plan: [{ values: lan }] });
	await assert.rejects(view.stage(view.editorPolicy(), [lan]), /已暂存.*DHCP 已完成 0\/1/);
	await view.stage(view.editorPolicy(), [lan]);
	assert.equal(attempts, 2);
	assert.equal(calls.filter(call => Array.isArray(call)).length, 2);
	assert.equal(view.devices.hosts.length, 1);
});

test('save and apply stops before applying if saving fails', async () => {
	const { view } = policySession();
	view.recordEdit(() => { view.mode = 'deny'; });
	let saves = 0;
	view.saveEdits = async () => { saves++; return false; };
	await view.finishChanges(false);
	assert.equal(saves, 1);
	assert.equal(view.hasUnsavedEdits(), true);
});

test('slow traffic sample backs off once and resumes selected interval', async () => {
	let delay = 2200;
	const { tick, view } = trafficView(async () => ({ ok: true, counters: {}, time: 1, elapsed_ms: delay }));
	await tick(0);
	assert.match(view.trafficMessage, /采样较慢/);
	delay = 50;
	await tick(5000);
	await tick(2000);
	assert.equal(view.trafficMessage, '');
});

test('diagnosis distinguishes the source of permission and active default routes', () => {
	assert.equal(model.permission('whitelist', 'deny'), '允许联网（单设备规则）');
	assert.equal(model.permission('default', 'deny'), '禁止联网（全局默认）');
	const route = [{ target: '::', mask: 0 }];
	assert.equal(model.uplinks({ interface: [{ interface: 'wan6', up: true, route, 'dns-server': ['::1'] },
		{ interface: 'wan', up: false, route }] }), 'wan6（有 DNS 配置）');
});

test('reverting policy edits clears dirty state but preserves staged DHCP work', () => {
	const { view } = policySession();
	view.recordEdit(() => { view.mode = 'deny'; });
	assert.ok(view.hasUnsavedEdits());
	view.recordEdit(() => { view.mode = 'allow'; });
	assert.equal(view.hasUnsavedEdits(), false);
	view.recordEdit(() => { view.selections.whitelist.delete(mac); }, lan);
	view.recordEdit(() => { view.selections.whitelist.add(mac); });
	assert.deepEqual(view.operations, [lan]);
});

test('only the last observation age changes without repainting device rows', async () => {
	const view = new Function('rpc', 'view', source)(
		{ declare: () => async () => null }, { extend: m => m });
	let paints = 0, online = {};
	Object.assign(view, {
		devices: { leaseError: true, online, lastSeen: { [mac]: 4 } },
		content: { isConnected: true }, connectionError: {}, updateDeviceView() { paints++; },
		readConnections: async () => ({ online, lastSeen: { [mac]: 5 } })
	});
	await view.refreshOnline();
	assert.equal(view.devices.lastSeen[mac], 5);
	assert.equal(paints, 0);
	online = { [mac]: true };
	await view.refreshOnline();
	assert.equal(paints, 1);
});

test('rechecking synchronizes the traffic switch, clears old samples and schedules a new poll', async () => {
	const { view, config } = policySession();
	let enabled = false;
	const polls = [];
	Object.assign(view, { trafficEnabled: true, trafficSample: {}, sortKey: 'down', draw() {},
		load: async () => [{ revision: '12', traffic_enabled: enabled }, snapshot, config, {}],
		scheduleTraffic(delay) { polls.push([this.trafficEnabled, delay]); } });
	await view.reloadEditor();
	assert.equal(view.trafficSample, null);
	assert.equal(view.sortKey, null);
	enabled = true;
	await view.reloadEditor();
	await view.reloadEditor();
	assert.deepEqual(polls, [[false, 0], [true, 0]]);
});

test('a ten-second refresh interval remains in effect after a slow sample', async () => {
	const { view, tick } = trafficView(async () => ({ ok: true, counters: {}, time: 1, elapsed_ms: 2300 }));
	view.trafficInterval = 10;
	await tick(0);
	await tick(10000);
	assert.equal(view.slowSample, false);
});

function updatePoller() {
	const timers = new Map();
	const window = {
		setTimeout(fn, ms) { timers.set(ms, fn); return ms; },
		clearTimeout(ms) { timers.delete(ms); }
	};
	const wait = new Function('rpc', 'window', source.slice(0, source.indexOf('return view.extend(')) +
		'return waitForUpdate;')({ declare() {} }, window);
	const controller = new AbortController(), stages = [];
	return { timers, controller, start: read => wait(read, r => stages.push(r.stage), controller.signal), stages,
		async tick(ms) {
			await new Promise(resolve => setImmediate(resolve));
			assert.ok(timers.has(ms), 'missing timer ' + ms);
			const fn = timers.get(ms);
			timers.delete(ms);
			fn();
		} };
}

test('update polling backs off while disconnected and resumes on the same job', async () => {
	const { start, tick, timers, stages } = updatePoller();
	let attempts = 0;
	const pending = start(async () => {
		if (++attempts <= 5) throw new Error('offline');
		return attempts === 6 ? { ok: true, busy: true, stage: 'installing' } : { ok: true, version: 'new' };
	});
	for (const delay of [2000, 4000, 8000, 10000, 10000, 1000]) await tick(delay);
	assert.equal((await pending).version, 'new');
	assert.equal(stages.at(-1), 'installing');
	assert.equal(timers.size, 0);
});

test('deadline or manual stop ends a hung update poll without retrying', async () => {
	for (const manual of [true, false]) {
		const { start, tick, controller, timers } = updatePoller();
		let calls = 0;
		const pending = start(() => { calls++; return new Promise(() => {}); });
		if (manual) controller.abort();
		else await tick(300000);
		assert.equal(await pending, null);
		assert.equal(calls, 1);
		assert.equal(timers.size, 0);
	}
});

test('a backend installation failure ends update polling immediately', async () => {
	const { start, timers } = updatePoller();
	await assert.rejects(start(async () => ({ ok: false, error: 'install failed' })), /install failed/);
	assert.equal(timers.size, 0);
});
