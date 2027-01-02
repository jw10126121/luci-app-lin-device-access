'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require dom';
'require session';
'require device_access_model as model';

const getTraffic = rpc.declare({ object: 'device_access', method: 'traffic', nobatch: true, reject: true });
const setTraffic = rpc.declare({ object: 'device_access', method: 'set_traffic', params: ['enabled'], reject: true });
const trafficIntervals = [1, 2, 3, 5, 10];
const trafficWaitMs = 8000;
const trafficFailureLimit = 3;
const trafficSorts = { down: '下载优先', up: '上传优先', combined: '总速优先' };
const followModes = { normal: '正常排序', pinned: '关注置顶', only: '只看关注' };

function formatRate(rate) {
	if (rate == null)
		return '—';
	const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
	let unit = 0;
	while (rate >= 1000 && unit < units.length - 1) {
		rate /= 1000;
		unit++;
	}
	return `${rate.toFixed(unit && rate < 100 ? 1 : 0)} ${units[unit]}`;
}

const getRevision = rpc.declare({ object: 'device_access', method: 'revision', reject: true });
const checkDNS = rpc.declare({ object: 'device_access', method: 'dns_check', reject: true });
const repairRules = rpc.declare({ object: 'device_access', method: 'repair', params: ['revision'], reject: true });
const ruleStatus = {
	healthy: '运行规则正常', disabled: '联网控制已关闭', legacy: '旧版配置需要迁移',
	include_mismatch: '防火墙加载配置需重新应用', rules_missing: '运行规则缺失',
	rules_drifted: '运行规则与配置不一致', snapshot_missing: '规则校验快照缺失',
	check_failed: '暂时无法核对防火墙，请重新检查'
};

function needsApply(state) {
	return state.migration && (!state.rule_status || ['legacy', 'include_mismatch'].includes(state.rule_status));
}

const getStatus = rpc.declare({ object: 'device_access', method: 'status', reject: true });
const validatePolicy = rpc.declare({
	object: 'device_access', method: 'validate', params: ['revision', 'policy', 'bindings'], reject: true
});
const revertConfig = rpc.declare({ object: 'uci', method: 'revert', params: ['config'], reject: true });
const getResult = rpc.declare({
	object: 'device_access',
	method: 'result',
	params: [ 'job' ],
	reject: true
});
const checkUpdate = rpc.declare({
	object: 'device_access', method: 'update_check', reject: true
});
const startUpdate = rpc.declare({
	object: 'device_access', method: 'update_start', params: [ 'version' ], reject: true
});
const getLeases = rpc.declare({ object: 'luci-rpc', method: 'getDHCPLeases', reject: true });
const getHostHints = rpc.declare({ object: 'luci-rpc', method: 'getHostHints', reject: true });
const getInterfaces = rpc.declare({ object: 'network.interface', method: 'dump', reject: true });
const getConnections = rpc.declare({ object: 'device_access', method: 'connections', reject: true });
const getLogs = rpc.declare({ object: 'device_access', method: 'logs', reject: true });
const clearLogs = rpc.declare({ object: 'device_access', method: 'clear_logs', reject: true });
const saveLogSettings = rpc.declare({
	object: 'device_access', method: 'save_log_settings',
	params: [ 'days', 'kib', 'connections_interval', 'logs_interval', 'guest_dhcp' ], reject: true
});

const networkLabels = { default: '跟随', allowed: '联网', restricted: '禁网' };
const ruleChoices = { default: '跟随全局', whitelist: '允许联网', blacklist: '禁止联网' };
const policyModes = {
	allow: { name: '默认允许联网', label: '允许联网' },
	deny: { name: '默认禁止联网', label: '禁止联网' }
};
const connectionNames = new Map([
	['wireless', '无线'],
	['wired', '有线']
]);

const presenceNames = new Map([
	['online', '在线'],
	['offline', '离线']
]);

const sourceLabels = { dhcp: '静态绑定', manual: '手动登记', router: '自动发现' };
const tableCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function macSet(values) {
	return new Set((values ?? []).map(normalizeMac).filter(Boolean));
}

function followOrder(macs) {
	return new Map([...macs].map((mac, index) => [mac, index]));
}

function policyMode(policy) {
	return policy.mode === 'deny' ? 'deny' : 'allow';
}

function policyLists(policy) {
	const lists = policy.lists;
	return {
		default: macSet(lists.default),
		whitelist: macSet(lists.whitelist),
		blacklist: macSet(lists.blacklist)
	};
}

function deviceRule(lists, mac) {
	if (lists.whitelist.has(mac))
		return 'whitelist';
	if (lists.blacklist.has(mac))
		return 'blacklist';
	return lists.default.has(mac) ? 'default' : '';
}

// Read the session view directly. rpcd merges committed data with LuCI's
// pending deltas, including changes made on the DHCP page.
function sessionPolicy(config) {
	const { main } = config;
	if (!main || !['0', '1'].includes(main.enabled))
		throw new Error('无法读取联网控制配置，请检查权限并刷新页面。');
	const list = value => [...macSet(L.toArray(value).flatMap(item => String(item).split(/\s+/)))].sort();
	const mode = main.mode || 'whitelist';
	const records = { names: {}, removed: {} };
	for (const [id, section] of Object.entries(config)) {
		const mac = normalizeMac(section.mac);
		if (section['.type'] !== 'device' || !mac || id !== deviceId(mac))
			continue;
		if (section.hostname)
			records.names[mac] = section.hostname;
		if (section.removed === '1')
			records.removed[mac] = { name: section.archived_name || '', ip: section.archived_ip || '' };
	}
	return {
		enabled: main.enabled === '1', mode: ['deny', 'whitelist'].includes(mode) ? 'deny' : 'allow',
		lists: {
			whitelist: mode === 'blacklist' ? [] : list(main.whitelist ?? (mode === 'whitelist' ? main.mac : [])),
			blacklist: mode === 'whitelist' ? [] : list(main.blacklist ?? (mode === 'blacklist' ? main.mac : [])),
			default: list(main.default_macs)
		},
		manual_macs: list(main.manual_macs), records
	};
}

function deviceId(mac) {
	return 'device_' + mac.replace(/:/g, '');
}

function hostSections(config) {
	return Object.values(config).filter(section => section['.type'] === 'host');
}

function sameData(a, b) {
	if (a === b) return true;
	if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b))
		return false;
	const keys = Object.keys(a);
	return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && sameData(a[key], b[key]));
}

// Never rewrite an unchanged UCI list. rpcd would emit a removal and one
// list-add for every existing entry, even for a simple hostname edit.
async function setOptions(id, current, options) {
	const remove = [], values = {};
	for (const [key, value] of Object.entries(options)) {
		if (value == null || value === '' || (Array.isArray(value) && !value.length)) {
			if (current[key] != null)
				remove.push(key);
		}
		else if (!sameData(Array.isArray(value) ? L.toArray(current[key]).slice().sort() : current[key], value))
			values[key] = value;
	}
	if (remove.length)
		await uci.callDelete('device_access', id, remove);
	if (Object.keys(values).length)
		await uci.callSet('device_access', id, values);
}

async function stagePolicy(config, policy, revision) {
	const { enabled, mode, lists, manual_macs, records } = policy;
	const previous = sessionPolicy(config).records;
	const targets = new Set([previous, records].flatMap(r => [...Object.keys(r.names), ...Object.keys(r.removed)]));
	for (const mac of targets) {
		const hostname = records.names[mac], archive = records.removed[mac];
		if (hostname === previous.names[mac] && sameData(archive, previous.removed[mac]))
			continue;
		const id = deviceId(mac);
		const options = { mac, hostname, removed: archive && '1', archived_name: archive?.name, archived_ip: archive?.ip };
		if (!hostname && !archive)
			await uci.callDelete('device_access', id);
		else if (config[id])
			await setOptions(id, config[id], options);
		else
			await uci.callAdd('device_access', 'device', id, Object.fromEntries(Object.entries(options).filter(([, v]) => v)));
	}
	await setOptions('main', config.main, {
		enabled: enabled ? '1' : '0', mode, backend: 'nft', revision: String(Number(revision) + 1),
		whitelist: lists.whitelist, blacklist: lists.blacklist, default_macs: lists.default, manual_macs, mac: null
	});
}

// A second reservation requires two known, disjoint subnets. A MAC-only
// host (including "ignore") may apply to either network, so keep blocking it.
function bindingConflicts(hosts, devices, nets, mac, ip) {
	const net = subnetFor(nets, ip);
	const byMac = hosts.filter(host => {
		if (!hostHasMac(host, mac))
			return false;
		const ips = L.toArray(host.ip);
		return !ips.length || ips.some(value => {
			const other = subnetFor(nets, value);
			return !net || !other || (other.start <= net.end && net.start <= other.end);
		});
	});
	const byIP = hosts.filter(host => L.toArray(host.ip).includes(ip));
	const match = byMac.length === 1 && byIP.length === 1 && byMac[0] === byIP[0] ? byMac[0] : null;
	const owners = match ? hostMacs(match) : new Set([mac]);
	const inUse = devices.some(device => !owners.has(device.mac) && [...device.addresses].some(addr => addr.split('/')[0] === ip));
	return { match, duplicateMac: byMac.length > 0, duplicateIP: inUse || (!match && byIP.length > 0) };
}

const guestBindingDisabled = '访客网 DHCP 静态绑定已关闭，请在全局设置中开启。';

function planBindings(hosts, bindings, devices, nets, guestDHCP = false) {
	const reserved = hosts.slice();
	return bindings.map(({ mac, ip, name, replace, zone, followConnection }) => {
		if (followConnection && (!zone || devices.find(device => device.mac === mac)?.currentZone !== zone))
			throw new Error('设备已切换网络或无法确认当前接入网络，请刷新后重新编辑。');
		const network = zone ?? subnetFor(nets, ip)?.zone;
		if (network === 'guest' && !guestDHCP)
			throw new Error(guestBindingDisabled);
		const error = addressError(nets, network, ip);
		if (error)
			throw new Error(error);
		const { match, duplicateMac, duplicateIP } = bindingConflicts(reserved, devices, nets, mac, ip);
		const target = match?.['.name'];
		if (duplicateIP || (replace ? !target : duplicateMac))
			throw new Error('DHCP 静态绑定已变化或 MAC、IP 已被使用，请刷新并更换后重试。');
		reserved.push({ mac, ip });
		return { target, values: name ? { mac, ip, name } : { mac, ip } };
	});
}

function storedPreference(key) {
	try {
		return window.localStorage.getItem(`device-access.${key}:${L.env.scriptname}`);
	}
	catch (error) {
		return null;
	}
}

function storePreference(key, value) {
	try {
		window.localStorage.setItem(`device-access.${key}:${L.env.scriptname}`, String(value));
	}
	catch (error) {
		// Keep the settings for the current page when storage is unavailable.
	}
}

function refreshSwitch(input, label) {
	return E('label', { class: 'device-access-switch' }, [
		input, E('span', { 'aria-hidden': 'true' }), label
	]);
}

// Lucide icons, ISC license. See /usr/share/doc/luci-app-lin-device-access/NOTICE.
const toolbarIcons = {
	'star': `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linejoin="round" aria-hidden="true">
			<path d="M12 2l3.1 6.4 7 1-5.05 5 1.2 7L12 18.1l-6.25 3.3 1.2-7-5.05-5 7-1Z"/>
		</svg>`,
	'eraser': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
			<path d="M21 21H8a2 2 0 0 1-1.42-.587l-3.994-3.999a2 2 0 0 1 0-2.828l10-10a2 2 0 0 1 2.829 0l5.999 6a2 2 0 0 1 0 2.828L12.834 21"/>
			<path d="m5.082 11.09 8.828 8.828"/>
		</svg>`,
	'sliders-horizontal': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
			<path d="M10 5H3M12 19H3M14 3v4M16 17v4M21 12h-9M21 19h-5M21 5h-7M8 10v4M8 12H3"/>
		</svg>`,
	'list-checks': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
			<path d="M13 5h8M13 12h8M13 19h8M3 17l2 2 4-4M3 7l2 2 4-4"/>
		</svg>`,
	'circle-plus': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
			<circle cx="12" cy="12" r="10"/><path d="M8 12h8M12 8v8"/>
		</svg>`,
	'refresh-cw': `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
			<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8M21 3v5h-5M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16M8 16H3v5"/>
		</svg>`,
};

function toolbarIcon(name) {
	const template = document.createElement('template');
	template.innerHTML = toolbarIcons[name];
	return template.content.firstElementChild;
}

function selectControl(select) {
	return E('span', { class: 'device-access-select' }, select);
}

async function copyText(element) {
	try {
		await navigator.clipboard.writeText(element.textContent);
		ui.addTimeLimitedNotification(null, E('p', '已复制。'), 2000, 'info');
	}
	catch (error) {
		const range = document.createRange();
		range.selectNodeContents(element);
		const selection = window.getSelection();
		selection.removeAllRanges();
		selection.addRange(range);
		ui.addNotification(null, E('p', '内容已选中，请手动复制。'), 'info');
	}
}

function checkReply(reply) {
	if (!reply || !reply.ok)
		throw new Error(reply?.error || '无法读取联网控制状态');
	return reply;
}

async function waitForSync(read) {
	for (let attempt = 0; attempt < 180; attempt++) {
		const result = checkReply(await read());
		if (!result.busy)
			return result;
		await new Promise(resolve => window.setTimeout(resolve, 1000));
	}
	throw new Error('路由器仍在同步，请稍后刷新页面查看结果');
}

// Only stop observing the accepted job. Never resubmit or interrupt installation.
async function waitForUpdate(read, progress, signal) {
	let timer, finish, delay = 1000;
	const stop = Symbol(), disconnected = Symbol();
	const stopped = new Promise(resolve => { finish = () => resolve(stop); });
	signal.addEventListener('abort', finish);
	const deadline = window.setTimeout(finish, 300000);
	try {
		while (!signal.aborted) {
			const result = await Promise.race([stopped, read().catch(() => disconnected)]);
			if (result === stop)
				return null;
			if (result === disconnected) {
				progress({ stage: '正在重新连接路由器，等待更新结果' });
				delay = Math.min(delay * 2, 10000);
			}
			else {
				if (!checkReply(result).busy)
					return result;
				progress(result);
				delay = 1000;
			}
			const pause = new Promise(resolve => { timer = window.setTimeout(resolve, delay); });
			if (await Promise.race([stopped, pause]) === stop)
				return null;
		}
		return null;
	}
	finally {
		window.clearTimeout(timer);
		window.clearTimeout(deadline);
		signal.removeEventListener('abort', finish);
	}
}

function normalizeMac(value) {
	const mac = typeof value === 'string' ? value.trim().toLowerCase().replace(/-/g, ':') : '';
	return /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) && mac !== '00:00:00:00:00:00' ? mac : null;
}

function normalizeDuid(value) {
	const duid = typeof value === 'string' ? value.trim().toLowerCase().replace(/[:-]/g, '') : '';
	return /^(?:[0-9a-f]{2}){2,}$/.test(duid) ? duid : null;
}

function addressDetails(device, subnets, onlyZone) {
	const lines = [];
	if (!device)
		return lines;
	const relevant = ip => !onlyZone || subnetFor(subnets, ip)?.zone === onlyZone;
	for (const ip of device.reachable)
		if (relevant(ip))
			lines.push(`${device.current === ip ? '当前地址' : '邻居记录'}　${ip}`);
	for (const { ip, zone, name } of device.reservations)
		if (!onlyZone || zone === onlyZone)
			lines.push(`${zoneNames[zone] || ''}静态绑定　${ip}${name ? `　${name}` : ''}`);
	for (const ip of device.leases)
		if (relevant(ip) && !device.reachable.includes(ip))
			lines.push(`最近租约　${ip}`);
	return lines;
}

function addressList(device) {
	const ipv6 = [...device.addresses].filter(ip => ip.includes(':'));
	const lines = [];
	if (device.primary) {
		const title = device.current ? '当前 IP' : device.lastIP ? '上次 IP' : '绑定 IP';
		lines.push(E('span', { title }, device.primary));
	}
	if (device.bindingIP && device.bindingIP !== device.primary)
		lines.push(E('span', { class: 'da-ip-binding', title: '绑定 IP' }, device.bindingIP));
	if (ipv6.length === 1 && ipv6[0].length <= 15) {
		lines.push(E('span', [ipv6[0]]));
	}
	else if (ipv6.length) {
		const ip = ipv6[0].split('/')[0];
		const label = ipv6.length > 1 ? `${ipv6.length} 个 IPv6 地址` :
			ip.length <= 15 ? ip : ip.replace(/^([^:]*:).+(:[^:]*)$/, '$1…$2');
		lines.push(E('button', {
			type: 'button', class: 'da-ip-summary', title: ipv6.join('\n'),
			'aria-label': '查看完整 IPv6 地址', 'aria-haspopup': 'dialog',
			click: () => ui.showModal('IPv6 地址', [
				E('div', { class: 'da-ip-details' }, ipv6.map(address => E('code', [address]))),
				E('div', { class: 'right' }, E('button', {
					type: 'button', class: 'btn cbi-button', click: () => ui.hideModal()
				}, '关闭'))
			])
		}, label));
	}
	return E('span', { class: 'da-ip-list' }, lines.length ? lines : '—');
}

function hostMacs(host) {
	return macSet(L.toArray(host.mac).flatMap(entry => String(entry).trim().split(/\s+/)));
}

function hostHasMac(host, mac) {
	return hostMacs(host).has(mac);
}

function validIPv4(value) {
	const parts = String(value).split('.');
	return parts.length === 4 && parts.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

const zoneNames = { lan: '主网', guest: '访客网' };

function ipv4Number(ip) {
	return ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
}

function interfaceSubnets(data) {
	const nets = [];
	for (const iface of data?.interface ?? []) {
		const zone = iface.interface;
		if (!Object.hasOwn(zoneNames, zone) || !iface.up)
			continue;
		for (const { address, mask } of iface['ipv4-address'] ?? []) {
			if (!validIPv4(address) || !Number.isInteger(mask) || mask < 1 || mask > 32)
				continue;
			const size = 2 ** (32 - mask);
			const start = Math.floor(ipv4Number(address) / size) * size;
			const base = [24, 16, 8, 0].map(shift => (start >>> shift) & 255).join('.');
			nets.push({ zone, address, start, end: start + size - 1, cidr: `${base}/${mask}` });
		}
	}
	return nets;
}

function subnetFor(nets, ip) {
	if (!validIPv4(ip))
		return null;
	const n = ipv4Number(ip);
	const matches = nets.filter(net => net.start <= n && n <= net.end);
	const net = matches[0];
	return net && matches.every(other => other.zone === net.zone && other.cidr === net.cidr) ? net : null;
}

function addressError(nets, zone, ip) {
	if (!nets.some(net => net.zone === zone))
		return '未读到所选网络的 IPv4 网段，请检查接口后刷新。';
	if (!validIPv4(ip))
		return '请输入有效的静态 IPv4 地址。';
	const net = subnetFor(nets, ip);
	if (!net || net.zone !== zone)
		return '地址不在所选网段内或网段重叠，请核对后更换。';
	if (nets.some(item => item.address === ip))
		return '该 IP 是路由器接口地址，请更换。';
	if (ipv4Number(ip) === net.start || ipv4Number(ip) === net.end)
		return '不能绑定网络地址或广播地址，请更换。';
	return '';
}

function cleanHostname(value) {
	const name = typeof value === 'string' ? value.trim() : '';
	return name === '*' || name === '-' ? '' : name;
}

async function readDiscovery() {
	const [leases, hints] = await Promise.allSettled([getLeases(), getHostHints()]);
	const data = {};
	const keys = ['dhcp_leases', 'dhcp_leases4', 'dhcp6_leases', 'dhcp_leases6'];
	const lists = keys.map(key => leases.value?.[key]).filter(Array.isArray);
	// Ignore countdown changes, but distinguish expired (0) and unlimited (false).
	if (lists.length)
		data.leases = lists.flat().filter(lease => lease.expires !== 0).map(({ expires, ...lease }) => lease);
	if (hints.value) {
		data.hints = {};
		for (const [key, hint] of Object.entries(hints.value)) {
			const mac = normalizeMac(key), name = cleanHostname(hint?.name);
			if (mac && name)
				data.hints[mac] = name;
		}
	}
	return data;
}

function deviceRows({ leases, hosts, connections, online, addresses: neighbors, hints = {},
		zones = {}, guests = {}, subnets = [], lastIPs = {} }, listed) {
	const devices = new Map();
	const bindingsByDuid = new Map();
	const macsByIP = new Map();
	function getDevice(value) {
		const mac = normalizeMac(value);
		if (!mac)
			return null;
		if (!devices.has(mac))
			devices.set(mac, { mac, bindingName: '', leaseName: '', addresses: new Set(), reservations: [], leases: [], reachable: [], bound: false });
		return devices.get(mac);
	}

	function applyBinding(device, host) {
		device.bound = true;
		device.bindingName ||= cleanHostname(host.name) || cleanHostname(host.hostname);
		for (const ip of L.toArray(host.ip)) {
			if (!ip || ip === 'ignore')
				continue;
			device.addresses.add(ip);
			if (validIPv4(ip)) {
				if (!device.reservations.some(item => item.ip === ip))
					device.reservations.push({ ip, zone: subnetFor(subnets, ip)?.zone, name: cleanHostname(host.name) || cleanHostname(host.hostname) });
				if (!macsByIP.has(ip))
					macsByIP.set(ip, new Set());
				macsByIP.get(ip).add(device.mac);
			}
		}
	}

	for (const host of hosts) {
		const macs = [...hostMacs(host)];
		for (const mac of macs)
			applyBinding(getDevice(mac), host);
		for (const entry of L.toArray(host.duid)) {
			const duid = normalizeDuid(entry);
			if (!duid)
				continue;
			const bindings = bindingsByDuid.get(duid) ?? [];
			bindings.push({ host, macs });
			bindingsByDuid.set(duid, bindings);
		}
	}

	for (const lease of leases) {
		const addresses = [lease.ipaddr, ...L.toArray(lease.ip6addrs?.length ? lease.ip6addrs : lease.ip6addr)]
			.filter(Boolean);
		const bindings = bindingsByDuid.get(normalizeDuid(lease.duid)) ?? [];
		const boundMacs = new Set(bindings.flatMap(binding => binding.macs));
		const neighborMacs = new Set(addresses.map(ip => normalizeMac(neighbors[ip.split('/')[0]])).filter(Boolean));
		const mac = normalizeMac(lease.macaddr) || (boundMacs.size === 1 ? [...boundMacs][0] : null) ||
			(neighborMacs.size === 1 ? [...neighborMacs][0] : null);
		const device = getDevice(mac);
		if (!device)
			continue;
		for (const { host, macs } of bindings) {
			if (!macs.length || macs.includes(mac))
				applyBinding(device, host);
		}
		device.leaseName ||= cleanHostname(lease.hostname);
		for (const address of addresses) {
			device.addresses.add(address);
			const ip = address.split('/')[0];
			if (validIPv4(ip) && !device.leases.includes(ip))
				device.leases.push(ip);
		}
	}

	for (const [ip, mac] of Object.entries(neighbors)) {
		const device = getDevice(mac);
		if (!device)
			continue;
		if (validIPv4(ip))
			device.reachable.push(ip);
		if (![...device.addresses].some(address => address.split('/')[0] === ip))
			device.addresses.add(ip);
	}

	for (const mac of listed)
		getDevice(mac);

	for (const mac of Object.keys(connections))
		getDevice(mac);

	for (const [mac, present] of Object.entries(online)) {
		if (present === true)
			getDevice(mac);
	}

	for (const [ip, macs] of macsByIP) {
		if (macs.size > 1)
			for (const mac of macs)
				(devices.get(mac).sharedBindings ??= []).push({ ip, macs });
	}

	return [...devices.values()]
		.map(device => {
			const { mac, reachable, reservations, leases } = device;
			const uniqueZone = ips => {
				const found = new Set(ips.map(ip => subnetFor(subnets, ip)?.zone));
				return found.size === 1 ? [...found][0] : '';
			};
			const present = online[mac] === true;
			// Association wins over an old neighbor during roaming. History is
			// only a hint for offline devices and never proves a current IP.
			const zone = zones[mac] ?? (guests[mac] ? 'guest' : uniqueZone(reachable) || (!present && uniqueZone(leases)) || '');
			const relevant = ip => zone ? subnetFor(subnets, ip)?.zone === zone : zones[mac] !== '';
			const live = reachable.filter(relevant);
			const recent = leases.filter(relevant);
			const current = present && live.length === 1 ? live[0] : '';
			const cached = lastIPs[mac];
			const lastIP = validIPv4(cached) && relevant(cached) ? cached : recent.length === 1 ? recent[0] : '';
			const ip = current || lastIP;
			const net = subnetFor(subnets, ip);
			const bound = reservations.find(item => item.ip === ip) || (net
				? reservations.find(item => subnetFor(subnets, item.ip)?.cidr === net.cidr)
				: reservations.find(item => item.zone === zone));
			const bindingIP = bound?.ip || (!zone && reservations.length === 1 ? reservations[0].ip : '');
			const primary = ip || bindingIP;
			device.bindingName = bound?.name || device.bindingName;
			return { ...device, zone, currentZone: present ? zone : '', current, lastIP, bindingIP, primary,
				name: device.bindingName || device.leaseName || hints[mac] || '' };
		})
		.sort((a, b) =>
			Number(online[b.mac] === true) - Number(online[a.mac] === true) ||
			(a.name || a.mac).localeCompare(b.name || b.mac) ||
			a.mac.localeCompare(b.mac));
}

return view.extend({
	addFooter() {
		if (this.readonly)
			return document.createDocumentFragment();
		this.applyButton = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-apply important', click: () => this.finishChanges(false)
		}, '保存并应用');
		this.saveButton = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-save', click: () => this.saveEdits()
		}, '保存');
		this.resetButton = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-reset', click: () => this.finishChanges(true)
		}, '重置');
		this.updateFooter();
		return E('div', { class: 'cbi-page-actions device-access-actions', 'aria-label': '联网控制操作' }, [
			this.applyButton, ' ', this.saveButton, ' ', this.resetButton
		]);
	},

	updateFooter() {
		if (this.policyStatus) {
			const pending = this.hasUnsavedEdits() || this.changes.device_access?.length;
			this.policyStatus.textContent = this.stale ? '配置已更新，请刷新页面'
				: this.state.migration ? ruleStatus[this.state.rule_status] || '联网规则需要重新应用'
				: this.hasUnsavedEdits() ? '有未保存的更改'
				: pending ? '列表含待应用的更改'
				: this.state.enabled ? '当前已启用' : '联网控制未启用，设备规则暂不生效';
			this.policyStatus.dataset.tone = this.state.enabled && !this.stale && !this.state.migration && !pending ? 'online' : 'unknown';
		}
		if (!this.applyButton)
			return;
		const unsaved = this.hasUnsavedEdits();
		this.applyButton.disabled = this.working || this.stale || !(unsaved || this.hasPending || needsApply(this.state));
		if (this.saveButton)
			this.saveButton.disabled = this.working || this.stale || !unsaved;
		this.resetButton.disabled = this.working || !(this.hasPending || unsaved);
	},

	async readDevices() {
		const [discovery, bindings, connections, interfaces] = await Promise.allSettled([
			readDiscovery(), uci.callLoad('dhcp'), this.readConnections(), getInterfaces()
		]);
		return {
			leases: discovery.value?.leases ?? [],
			hints: discovery.value?.hints ?? {},
			interfaces: interfaces.value,
			subnets: interfaceSubnets(interfaces.value),
			hosts: bindings.status === 'fulfilled' ? hostSections(bindings.value) : [],
			...(connections.value ?? { connections: {}, online: {}, ssids: {}, guests: {}, addresses: {}, lastConnections: {}, lastSsids: {} }),
			connectionError: connections.status === 'rejected',
			leaseError: !discovery.value?.leases,
			bindingError: bindings.status === 'rejected'
		};
	},

	async readConnections() {
		const data = checkReply(await getConnections());
		return {
			connections: data.connections ?? {}, online: data.online ?? {},
			ssids: data.ssids ?? {}, zones: data.zones ?? {}, guests: data.guests ?? {}, addresses: data.addresses ?? {},
			lastConnections: data.last_connections ?? {}, lastSsids: data.last_ssids ?? {}, lastIPs: data.last_ips ?? {}, lastSeen: data.last_seen ?? {}
		};
	},

	load() {
		return Promise.all([waitForSync(getStatus), this.readDevices(), uci.callLoad('device_access'), uci.changes()]);
	},

	render([state, devices, config, changes]) {
		this.config = config;
		this.completedBindings = null;
		this.retryImport = false;
		this.setChanges(changes);
		this.state = state;
		this.devices = devices;
		this.search = '';
		this.presenceFilter = '';
		this.connectionFilter = '';
		this.networkFilter = '';
		this.sourceFilter = '';
		this.zoneFilter = '';
		this.sortKey = null;
		this.sortDirection = 1;
		this.followed = followOrder(macSet((storedPreference('followed') || '').split(',')));
		const mode = storedPreference('follow-mode');
		this.followMode = this.followed.size && Object.hasOwn(followModes, mode) ? mode : 'normal';
		const interval = Number(storedPreference('traffic-interval'));
		this.trafficInterval = trafficIntervals.includes(interval) ? interval : 2;
		this.trafficEnabled = state.traffic_enabled === true;
		this.resetTraffic();
		this.working = false;
		const legacyAutoRefresh = storedPreference('refresh-interval') === '0' ? 'off' : 'on';
		this.autoRefresh = (storedPreference('auto-refresh') ?? legacyAutoRefresh) === 'on';
		this.autoRefreshLogs = storedPreference('log-auto-refresh') !== 'off';
		this.hasPermission = L.hasViewPermission();
		this.readonly = !this.hasPermission || !Array.isArray(state.lists?.default);
		this.content = E('div');
		this.resetEditor();
		this.draw();
		this.scheduleOnlineRefresh();
		const warnUnsaved = event => {
			if (this.content.isConnected && this.hasUnsavedEdits()) {
				event.preventDefault();
				event.returnValue = true;
			}
		};
		window.addEventListener('beforeunload', warnUnsaved);
		const revisionTimer = window.setInterval(() => {
			if (!this.content.isConnected) {
				window.clearInterval(revisionTimer);
				window.removeEventListener('beforeunload', warnUnsaved);
			}
			else if (!document.hidden)
				this.checkRevision();
		}, 45000);
		const onVisibilityChange = () => {
			if (!this.content.isConnected) {
				document.removeEventListener('visibilitychange', onVisibilityChange);
				return;
			}
			if (!document.hidden)
				this.checkRevision();
			if (!this.trafficEnabled)
				return;
			if (document.hidden) {
				this.trafficSample = this.rates = null;
				this.updateRates();
			}
			this.scheduleTraffic(0);
		};
		document.addEventListener('visibilitychange', onVisibilityChange);
		this.scheduleTraffic(0);
		return E('div', { class: 'device-access' }, [
			E('link', { rel: 'stylesheet', href: `${L.resource('device-access.css')}?v=${encodeURIComponent(state.installed_version || '')}` }),
			E('div', { class: 'device-access-heading' }, [
				E('h2', { class: 'device-access-title' }, '联网控制')
			]),
			this.content,
			this.renderLogs()
		]);
	},

	showSettings() {
		if (this.working)
			return;
		const { log_settings: retention, refresh_settings: intervals } = this.state;
		const guest = E('input', { type: 'checkbox', role: 'switch', 'aria-describedby': 'da-guest-dhcp-note' });
		guest.checked = this.state.guest_dhcp === true;
		guest.disabled = this.readonly || typeof this.state.guest_dhcp !== 'boolean';
		const numericSetting = (id, label, value, min, max, disabled = false) => {
			const name = `device-access-${id}`;
			const input = E('input', {
				id: name, type: 'number', min, max, step: 1, required: '', value,
				class: 'cbi-input-text device-access-control'
			});
			input.disabled = disabled;
			return [input, E('label', { class: 'device-access-setting-field', for: name }, [label, input])];
		};
		const [deviceInterval, deviceField] = numericSetting('refresh-interval', '连接状态刷新间隔（秒）', intervals?.connections ?? 30, 5, 300, this.readonly || !intervals);
		const [logInterval, logField] = numericSetting('log-refresh-interval', '日志刷新间隔（秒）', intervals?.logs ?? 10, 5, 300, this.readonly || !intervals);
		const [days, daysField] = numericSetting('log-days', '日志保留天数（1–30）', retention?.days ?? 3, 1, 30, this.readonly);
		const [kib, sizeField] = numericSetting('log-kib', '日志大小上限（16–48 KiB）', retention?.kib ?? 32, 16, 48, this.readonly);
		const status = E('p', { role: 'status', class: 'device-access-settings-message' });
		const cancel = E('button', { type: 'button', class: 'btn cbi-button', click: () => ui.hideModal() }, '取消');
		const save = E('button', {
			type: 'button', class: 'btn cbi-button cbi-button-action',
			click: async () => {
				if (this.working || this.readonly || !retention)
					return;
				const inputs = intervals ? [days, kib, deviceInterval, logInterval] : [days, kib];
				if (!inputs.every(input => input.reportValidity()))
					return;
				const retentionChanged = days.valueAsNumber !== retention.days || kib.valueAsNumber !== retention.kib;
				const intervalChanged = intervals &&
					(deviceInterval.valueAsNumber !== intervals.connections || logInterval.valueAsNumber !== intervals.logs);
				const guestChanged = !guest.disabled && guest.checked !== this.state.guest_dhcp;
				if (guestChanged && !guest.checked && this.bindingChanges?.bindings.some(binding =>
					(binding.zone ?? subnetFor(this.devices.subnets, binding.ip)?.zone) !== 'lan')) {
					status.textContent = '请先应用或重置待处理的访客网绑定，再关闭此设置。';
					return;
				}
				if (!retentionChanged && !intervalChanged && !guestChanged) {
					ui.hideModal();
					return;
				}
				const controls = [...inputs, save, cancel];
				if (!guest.disabled) controls.push(guest);
				for (const control of controls)
					control.disabled = true;
				this.setWorking(true, '正在保存设置');
				try {
					const args = [days.value, kib.value];
					if (intervalChanged || guestChanged)
						args.push(deviceInterval.value, logInterval.value);
					if (guestChanged)
						args.push(guest.checked);
					const result = checkReply(await saveLogSettings(...args));
					if (guestChanged && result.guest_dhcp !== guest.checked)
						throw new Error('未能保存访客网设置，请更新插件后刷新页面。');
					if (typeof result.guest_dhcp === 'boolean')
						this.state.guest_dhcp = result.guest_dhcp;
					this.state.log_settings = result.log_settings;
					if (result.refresh_settings)
						this.state.refresh_settings = result.refresh_settings;
					this.scheduleOnlineRefresh();
					this.refreshLogs();
					ui.hideModal();
				}
				catch (error) {
					status.textContent = error.message;
				}
				finally {
					for (const control of controls)
						control.disabled = false;
					this.setWorking(false);
				}
			}
		}, '保存设置');
		save.disabled = this.readonly || !retention;
		ui.showModal('设置', [
			E('div', { class: 'device-access-modal-settings' }, [
				refreshSwitch(guest, '访客网 DHCP 静态绑定'),
				E('p', { id: 'da-guest-dhcp-note' }, '关闭后仍显示访客设备，保留已有绑定。此设置不影响自动分配地址和联网权限。'),
				E('div', { class: 'device-access-setting-fields' }, [deviceField, logField]),
				E('p', intervals
					? '刷新间隔保存在路由器，范围为 5–300 秒。'
					: '更新路由器上的插件后可设置刷新间隔。'),
				...(retention ? [
					E('div', { class: 'device-access-setting-fields' }, [daysField, sizeField]),
					E('p', '日志保留设置对路由器生效，最多保留 512 条。缩小保存范围时会清理较旧的记录。')
				] : [E('p', '更新路由器上的插件后可设置日志保留范围。')]),
				status
			]),
			E('div', { class: 'right' }, [cancel, ' ', save])
		]);
	},

	async showUpdate() {
		if (this.working || this.readonly || !this.state.update_supported)
			return;
		const status = E('p', { role: 'status' });
		const versions = E('div');
		const close = E('button', {
			type: 'button', class: 'btn cbi-button', click: () => ui.hideModal()
		}, '关闭');
		const actions = E('div', { class: 'button-row' }, [close]);
		ui.showModal('插件更新', [versions, status, actions]);
		status.textContent = '正在检查 GitHub Releases…';
		try {
			const { installed, latest, format, available, note } = checkReply(await checkUpdate());
			dom.content(versions, [
				E('p', [`当前版本 ${installed}（${format.toUpperCase()}）`]),
				...(latest ? [E('p', [`最新版本 ${latest}`])] : [])
			]);
			status.textContent = note || (available ? '可下载并安装新版本。' : '当前版本已是最新版本。');
			if (available && latest) {
				actions.append(E('button', {
					type: 'button', class: 'btn cbi-button cbi-button-action',
					click: () => this.installUpdate(latest, status)
				}, '安装更新'));
			}
		}
		catch (error) {
			status.textContent = `检查更新失败。 ${error.message}`;
		}
	},

	hasUnsavedEdits() {
		return this.operations.length > 0;
	},

	async installUpdate(version, status) {
		if (this.working || this.readonly)
			return;
		if (this.hasUnsavedEdits() || this.hasPending) {
			status.textContent = '请先应用或重置联网设置，再安装更新。';
			return;
		}
		if (!window.confirm(`安装插件 ${version}？安装后需要重新加载页面。`))
			return;

		ui.hideModal();
		this.setWorking(true, '正在准备插件更新');
		try {
			const { job } = checkReply(await startUpdate(version));
			const controller = new AbortController();
			this.progress.append(E('button', { type: 'button', class: 'btn cbi-button',
				click: () => controller.abort() }, '停止等待（后台继续安装）'));
			const installed = await waitForUpdate(() => getResult(job), result => {
				if (result.stage)
					this.showProgress(result);
			}, controller.signal);
			if (!installed) {
				const reason = controller.signal.aborted ? '已停止等待' : '等待更新结果已超过 5 分钟';
				ui.addNotification(null, E('p', [reason + '。后台安装可能仍在进行，请稍后刷新页面核对版本，避免重复安装。']), 'warning');
				return;
			}
			this.state.installed_version = installed.version;
			ui.showModal('插件更新完成', [
				E('p', [`已安装 ${installed.version}。请重新加载页面以使用新版本。`]),
				E('div', { class: 'button-row' }, [
					E('button', {
						type: 'button', class: 'btn cbi-button', click: () => ui.hideModal()
					}, '关闭'),
					E('button', {
						type: 'button', class: 'btn cbi-button cbi-button-action', click: () => window.location.reload()
					}, '重新加载页面')
				])
			]);
		}
		catch (error) {
			ui.addNotification(null, E('p', [`插件更新失败。 ${error.message}`]), 'danger');
		}
		finally {
			this.setWorking(false);
			this.refreshLogs();
		}
	},

	renderLogs() {
		const output = E('pre', { class: 'device-access-log-output', tabindex: 0, 'aria-label': '日志记录' });
		const status = E('span', { class: 'device-access-note', role: 'status' });
		const autoRefresh = E('input', { type: 'checkbox', role: 'switch' });
		autoRefresh.checked = this.autoRefreshLogs;
		const refresh = E('button', { type: 'button', class: 'btn cbi-button device-access-control' },
			[toolbarIcon('refresh-cw'), '刷新日志']);
		const clear = E('button', { type: 'button', class: 'btn cbi-button device-access-control da-clear-logs' },
			[toolbarIcon('eraser'), '清空日志']);
		let entries = '';
		const filter = E('input', { type: 'search', placeholder: '搜索日志、配置版本或设备', 'aria-label': '搜索日志' });
		const levelFilter = E('select', { 'aria-label': '日志级别' }, ['全部', '警告和错误', '仅错误'].map((label, index) =>
			E('option', { value: String(index) }, label)));
		const copy = E('button', { type: 'button', class: 'btn cbi-button', click: () => copyText(output) }, '复制结果');
		const panel = this.logPanel = E('details', { class: 'device-access-panel device-access-logs' }, [
			E('summary', '日志'),
			E('div', { class: 'device-access-toolbar' }, [
				refreshSwitch(autoRefresh, '日志自动刷新'),
				E('div', { class: 'da-log-actions' }, [refresh, clear]), filter, levelFilter, copy, status
			]),
			output
		]);
		const formatTime = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'short', timeStyle: 'medium', hour12: false });
		let timer, loading = false;
		this.updateLogControls = () => {
			autoRefresh.disabled = this.working;
			refresh.disabled = this.working || loading;
			clear.disabled = this.readonly || this.working || loading || !entries;
		};
		this.updateLogControls();
		this.scheduleLogRefresh = () => {
			window.clearTimeout(timer);
			if (panel.open && autoRefresh.checked)
				timer = window.setTimeout(() => {
					if (!panel.isConnected)
						return;
					if (document.hidden)
						this.scheduleLogRefresh();
					else
						this.refreshLogs();
				}, (this.state.refresh_settings?.logs ?? 10) * 1000);
		};
		const displayLogs = () => {
			const lines = (entries || '').split('\n').filter(entry => {
				const level = entry.split('\t')[1];
				if (levelFilter.value === '2' && level !== 'ERROR') return false;
				if (levelFilter.value === '1' && level !== 'ERROR' && level !== 'WARN') return false;
				return entry && entry.toLowerCase().includes(filter.value.trim().toLowerCase());
			}).reverse().map(entry => {
				const [epoch, level, message] = entry.split('\t');
				const time = new Date(Number(epoch) * 1000);
				const label = level === 'ERROR' ? '错误' : level === 'WARN' ? '警告' : '信息';
				return message && Number.isFinite(time.getTime()) ? `${formatTime.format(time)}  ${label}  ${message}` : entry;
			}).join('\n');
			if (output.textContent !== lines)
				output.textContent = lines;
			copy.disabled = !lines;
			const nextStatus = lines ? '' : entries ? '无匹配日志。' : '暂无日志。';
			if (status.textContent !== nextStatus)
				status.textContent = nextStatus;
		};
		filter.addEventListener('input', displayLogs);
		levelFilter.addEventListener('change', displayLogs);
		const loadLogs = async (clearFirst = false) => {
			if (!panel.open || loading || (clearFirst && clear.disabled))
				return;
			if (clearFirst && !window.confirm('确定清空全部日志？清空后无法恢复。'))
				return;
			loading = true;
			this.updateLogControls();
			window.clearTimeout(timer);
			try {
				entries = checkReply(clearFirst ? await clearLogs() : await getLogs()).entries;
				displayLogs();
			}
			catch (error) {
				status.textContent = (clearFirst ? '无法清空日志。' : '无法读取日志。') + error.message;
			}
			finally {
				loading = false;
				this.updateLogControls();
				this.scheduleLogRefresh();
			}
		};
		this.refreshLogs = () => loadLogs();
		clear.addEventListener('click', () => loadLogs(true));
		panel.addEventListener('toggle', () => {
			if (panel.open)
				this.refreshLogs();
			else
				window.clearTimeout(timer);
		});
		autoRefresh.addEventListener('change', () => {
			this.autoRefreshLogs = autoRefresh.checked;
			storePreference('log-auto-refresh', autoRefresh.checked ? 'on' : 'off');
			this.scheduleLogRefresh();
		});
		refresh.addEventListener('click', this.refreshLogs);
		return panel;
	},

	resetEditor(policy = sessionPolicy(this.config), operations = []) {
		if (!operations.length)
			this.savedPolicy = policy;
		this.enabled = policy.enabled;
		this.mode = policyMode(policy);
		this.selections = policyLists(policy);
		this.manualMacs = macSet(policy.manual_macs);
		this.records = { names: { ...policy.records?.names }, removed: { ...policy.records?.removed } };
		this.operations = operations;
		if (!operations.length)
			this.saveError = null;
		this.batchActive = false;
		this.batchSelection = new Set();
	},

	editorPolicy() {
		return structuredClone({
			enabled: this.enabled,
			lists: {
				default: [...this.selections.default].sort(),
				whitelist: [...this.selections.whitelist].sort(),
				blacklist: [...this.selections.blacklist].sort()
			},
			mode: this.mode,
			manual_macs: [...this.manualMacs].sort(),
			records: this.records
		});
	},

	recordEdit(edit, binding = null) {
		edit();
		// Keep DHCP writes even if the policy was edited back to its saved value.
		this.operations = this.operations.filter(Boolean);
		if (binding)
			this.operations.push(binding);
		if (!sameData(this.savedPolicy, this.editorPolicy()))
			this.operations.push(null);
		if (!this.hasUnsavedEdits())
			this.saveError = null;
		this.updateFooter();
	},

	updateActions() {
		const writable = !this.working && !this.readonly;
		const visible = [...this.rowCheckboxes.keys()].filter(mac => this.batchSelection.has(mac)).length;
		const total = this.batchSelection.size;
		this.batchButtonLabel.textContent = this.batchActive ? '退出批量操作' : '批量操作';
		this.batchButton.setAttribute('aria-expanded', String(this.batchActive));
		this.batchButton.disabled = !writable;
		this.batchToolbar.hidden = !this.batchActive;
		this.selectAllButton.disabled = !writable || visible === this.rowCheckboxes.size;
		this.clearAllButton.disabled = !writable || !total;
		const selected = [...this.batchSelection];
		this.followButton.disabled = !writable || !selected.some(mac => !this.followed.has(mac));
		this.unfollowButton.disabled = !writable || !selected.some(mac => this.followed.has(mac));
		for (const button of this.batchRuleButtons)
			button.disabled = !writable || !total;
		this.selectionCount.textContent = visible < total
			? `已选 ${total} 台（${total - visible} 台未显示）` : `已选 ${total} 台`;
	},

	selectDevice(mac, selected) {
		const selection = this.batchSelection;
		if (selected)
			selection.add(mac);
		else
			selection.delete(mac);
	},

	selectVisible(selected) {
		if (this.working || this.readonly)
			return;
		if (!selected)
			this.batchSelection.clear();
		else
			for (const mac of this.rowCheckboxes.keys())
				this.selectDevice(mac, selected);
		this.drawTable();
	},

	ruleOptions() {
		return Object.entries(ruleChoices).map(([value, label]) => E('option', { value }, label));
	},

	setDeviceRule(mac, action) {
		this.selections.default.delete(mac);
		this.selections.whitelist.delete(mac);
		this.selections.blacklist.delete(mac);
		this.selections[action]?.add(mac);
	},

	clearDevicePolicy(mac) {
		this.manualMacs.delete(mac);
		delete this.records.names[mac];
		delete this.records.removed[mac];
		this.setDeviceRule(mac, '');
	},

	configureDevice(mac, manual = false) {
		if (this.records.removed[mac])
			this.clearDevicePolicy(mac);
		// Only the Add Device form registers a manual device. Changing a rule
		// or hostname must not unlock network selection on a discovered device.
		if (manual)
			this.manualMacs.add(mac);
	},

	setBatchActive(active) {
		this.batchActive = active;
		this.batchSelection.clear();
		this.batchStatus.textContent = '';
		this.drawTable();
		this.batchButton.focus({ preventScroll: true });
	},

	applyBatchRule(action) {
		const macs = [...this.batchSelection];
		const count = macs.length;
		if (!this.batchActive || this.working || this.readonly || !count)
			return;
		this.recordEdit(() => {
			for (const mac of macs) {
				this.configureDevice(mac);
				this.setDeviceRule(mac, action);
			}
		});
		this.setBatchActive(false);
		this.batchStatus.textContent = `${count} 台设备已选择「${ruleChoices[action]}」，应用后生效。`;
	},

	removeRecord(device) {
		const { mac, name } = device;
		if (this.working || this.readonly || this.devices.bindingError ||
			!device.configured || this.devicesByMac.get(mac)?.bound)
			return;
		if (!window.confirm(`删除 ${name || mac} 的设备配置？应用后，该设备按全局默认策略执行。`))
			return;
		this.recordEdit(() => this.clearDevicePolicy(mac));
		this.batchSelection.delete(mac);
		this.draw();
		this.focusDeviceEditor(mac);
	},

	focusDeviceEditor(mac) {
		(this.table.querySelector(`[data-policy-mac="${mac}"]`) ?? this.addDeviceButton)
			.focus({ preventScroll: true });
	},

	showDevicePolicy({ device } = {}) {
		if (this.working || this.readonly)
			return;
		const editing = Boolean(device);
		const macField = E('input', {
			id: 'da-device-mac', type: 'text', value: device?.mac ?? '', readonly: editing ? '' : null,
			required: '', placeholder: 'AA:BB:CC:DD:EE:FF', autocomplete: 'off', spellcheck: 'false'
		});
		const initialName = device?.manualName || device?.detectedName || device?.name || '';
		const nameField = E('input', {
			id: 'da-device-name', type: 'text', maxlength: 128,
			value: initialName, placeholder: '自动获取'
		});
		const addBinding = E('input', { id: 'da-add-binding', type: 'checkbox' });
		const { subnets } = this.devices;
		const status = E('p', { role: 'alert', class: 'da-editor-error', hidden: '' });
		const details = E('div', { class: 'da-binding-details' });
		const followConnection = editing && !device.manual;
		const fixedZone = followConnection ? device.currentZone : '';
		const guestDHCP = this.state.guest_dhcp === true;
		const guestLocked = fixedZone === 'guest' && !guestDHCP;
		const zoneField = followConnection ? null : E('select', { id: 'da-binding-zone', disabled: '' },
			Object.entries(zoneNames).filter(([zone]) => zone === 'lan' || guestDHCP).map(([zone, label]) => E('option', { value: zone }, label)));
		let zoneChosen = false;
		const bindingZone = () => zoneField ? zoneField.value : fixedZone;
		addBinding.disabled = guestLocked || (followConnection && !fixedZone);
		const ipField = E('input', {
			id: 'da-device-ip', type: 'text', inputmode: 'decimal', autocomplete: 'off',
			placeholder: '请输入静态 IPv4 地址', disabled: ''
		});
		const subnetHint = E('small');
		const typed = {};
		const updateSubnetHint = () => {
			ipField.disabled = subnetHint.hidden = !addBinding.checked;
			if (zoneField)
				zoneField.disabled = !addBinding.checked;
			status.hidden = true;
			const zone = bindingZone();
			const ranges = [...new Set(subnets.filter(net => net.zone === zone).map(net => net.cidr))];
			const ip = ipField.value.trim();
			const error = ip || !ranges.length ? addressError(subnets, zone, ip) : '';
			subnetHint.classList.toggle('da-editor-error', !!error);
			subnetHint.textContent = [...ranges, error].filter(Boolean).join('　');
		};
		const fillAddress = () => {
			const entry = this.devicesByMac.get(normalizeMac(macField.value));
			if (zoneField && !zoneChosen)
				zoneField.value = guestDHCP && entry?.currentZone === 'guest' ? 'guest' : 'lan';
			const zone = bindingZone();
			const rows = addressDetails(entry, subnets, fixedZone);
			details.replaceChildren(...rows.map(text => E('div', [text])));
			details.hidden = !rows.length;
			const inZone = ip => subnetFor(subnets, ip)?.zone === zone;
			const leases = entry?.leases.filter(inZone) || [];
			ipField.value = typed[zone] ?? entry?.reservations.find(item => item.zone === zone)?.ip ??
				(entry?.current && inZone(entry.current) ? entry.current : leases.length === 1 ? leases[0] : '');
			updateSubnetHint();
		};
		fillAddress();
		macField.addEventListener('input', fillAddress);
		addBinding.addEventListener('change', updateSubnetHint);
		zoneField?.addEventListener('change', () => {
			zoneChosen = true;
			fillAddress();
		});
		ipField.addEventListener('input', () => {
			typed[bindingZone()] = ipField.value;
			updateSubnetHint();
		});
		const ruleSelect = E('select', { id: 'da-fallback', class: 'device-access-control' }, this.ruleOptions());
		ruleSelect.value = device?.rule || 'default';
		if (!editing) {
			let ruleChosen = false;
			ruleSelect.addEventListener('change', () => { ruleChosen = true; });
			macField.addEventListener('input', () => {
				if (ruleChosen)
					return;
				const mac = normalizeMac(macField.value);
				const alreadyBound = this.devicesByMac.get(mac)?.bound && !this.records.removed[mac];
				ruleSelect.value = (alreadyBound && deviceRule(this.selections, mac)) || 'default';
			});
		}
		let stagedMac = null;
		const submitLabel = editing ? '保存' : '确认添加';
		const submitButton = E('button', { type: 'submit', class: 'btn cbi-button-action' }, submitLabel);
		const submit = async event => {
			event.preventDefault();
			if (this.working)
				return;
			const mac = normalizeMac(macField.value);
			const existing = this.devicesByMac.get(mac);
			const duplicate = !editing && stagedMac !== mac && !this.records.removed[mac] &&
				(this.manualMacs.has(mac) || this.records.names[mac] || (!existing?.bound && deviceRule(this.selections, mac)));
			if (!mac || duplicate) {
				status.textContent = mac ? '此 MAC 已有记录，请在列表中编辑该设备。' : '请输入有效的 MAC 地址。';
				status.hidden = false;
				return;
			}
			const hostname = nameField.value.trim();
			const ip = ipField.value.trim();
			const bindingName = hostname || device?.detectedName || existing?.name || '';
			const label = bindingName || mac;
			let binding = null;
			if (addBinding.checked) {
				if (this.devices.bindingError) {
					status.textContent = '无法读取 DHCP 静态绑定，请刷新设备列表后重试。';
					status.hidden = false;
					return;
				}
				const zone = bindingZone();
				const error = addressError(subnets, zone, ip);
				if (error) {
					status.textContent = error;
					status.hidden = false;
					return;
				}
				const { match, duplicateMac, duplicateIP } = bindingConflicts(this.editorHosts, [...this.devicesByMac.values()], subnets, mac, ip);
				if (match && !duplicateIP) {
					if (this.bindingChanges?.bindings.some(item => item.ip === ip)) {
						status.textContent = '此绑定已保存，请先应用或重置待应用的修改。';
						status.hidden = false;
						return;
					}
					const existingName = String(match.name || match.hostname || mac).trim();
					const count = hostMacs(match).size;
					const shared = count > 1 ? `此修改会影响共用该绑定的 ${count} 个 MAC。` : '';
					if (!window.confirm(`该 MAC 和 IP 已绑定到主机名「${existingName}」。${shared}继续将绑定主机名覆盖为「${label}」吗？`))
						return;
				}
				else if (duplicateMac || duplicateIP) {
					const conflicts = [duplicateMac && '此 MAC 在同一网段已有绑定或原绑定网段未知', duplicateIP && '此 IP 已被其他设备使用'];
					status.textContent = `${conflicts.filter(Boolean).join('，')}，请更换后重试。`;
					status.hidden = false;
					return;
				}
				binding = { mac, ip, zone, name: bindingName, replace: !!match, followConnection };
			}
			const rule = ruleSelect.value;
			const nameChanged = hostname !== (stagedMac ? this.records.names[mac] || '' : initialName);
			if (!stagedMac && editing && !binding && !nameChanged && rule === (device.rule || 'default')) {
				ui.hideModal();
				this.focusDeviceEditor(mac);
				return;
			}
			const previous = this.editorPolicy();
			const edits = this.operations.slice();
			const batchSelection = this.batchActive ? this.batchSelection : null;
			this.recordEdit(() => {
				this.configureDevice(mac, !editing);
				if (!editing || nameChanged) {
					if (hostname)
						this.records.names[mac] = hostname;
					else
						delete this.records.names[mac];
				}
				this.setDeviceRule(mac, rule);
			}, binding);
			if (this.hasUnsavedEdits()) {
				form.inert = true;
				submitButton.disabled = true;
				submitButton.textContent = '正在保存…';
				status.hidden = true;
				const saved = await this.saveEdits(error => {
					if (error.policySaved) {
						stagedMac = mac;
						macField.readOnly = true;
						this.resetEditor();
					}
					else
						this.resetEditor(previous, edits);
					if (!error.policySaved && edits.length)
						this.saveError = '请重试保存之前的修改。';
					status.textContent = error.message;
					status.hidden = false;
				});
				if (batchSelection) {
					this.batchActive = true;
					this.batchSelection = batchSelection;
				}
				if (!saved) {
					form.inert = false;
					submitButton.disabled = false;
					submitButton.textContent = submitLabel;
					return;
				}
			}
			ui.hideModal();
			if (binding)
				this.refreshDevices();
			if (!editing && this.batchActive)
				this.batchSelection.add(mac);
			if (batchSelection)
				this.draw();
			if (!editing && !this.table.querySelector(`[data-device-mac="${mac}"]`)) {
				if (this.followMode === 'only' && !this.followed.has(mac))
					this.setFollowMode('pinned');
				this.clearDeviceFilters();
			}
			this.focusDeviceEditor(mac);
		};
		const bindingLabel = device?.bound ? '添加或更新 DHCP 静态绑定' : '同时添加到 DHCP 静态绑定';
		const addressField = E('label', { class: 'device-access-setting-field', for: ipField.id }, ['静态 IPv4 地址', ipField]);
		const form = E('form', { class: 'device-access-modal-settings da-policy-editor', novalidate: '', submit }, [
			E('div', { class: 'da-identity-fields' }, [
				E('label', { class: 'device-access-setting-field', for: macField.id }, ['MAC 地址（必填）', macField]),
				E('label', { class: 'device-access-setting-field', for: nameField.id }, ['主机名', nameField])
			]),
			details,
			E('label', { class: 'device-access-setting-field da-binding-toggle', for: addBinding.id },
				[addBinding, fixedZone ? `${bindingLabel}（${zoneNames[fixedZone]}）` : bindingLabel]),
			zoneField ? E('div', { class: 'da-identity-fields' }, [
				E('label', { class: 'device-access-setting-field', for: zoneField.id }, ['绑定网络', zoneField]),
				addressField
			]) : guestLocked ? E('small', guestBindingDisabled) : fixedZone ? addressField : E('small', '无法确认当前接入网络，请在设备连上主网或访客网后刷新。'),
			subnetHint,
			E('label', { class: 'device-access-setting-field da-fallback', for: ruleSelect.id },
				['联网设置', ruleSelect]),
			status,
			E('div', { class: 'button-row da-editor-footer' }, [
				E('button', { type: 'button', class: 'btn', click: () => ui.hideModal() }, '取消'),
				submitButton
			])
		]);
		ui.showModal(editing ? '编辑设备' : '添加设备', [form], 'device-access-editor-modal');
	},

	sourceCell({ source }) {
		return E('td', { class: 'td device-access-source' }, [
			E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, '设备来源'),
			E('span', { class: 'da-source-label' }, sourceLabels[source])
		]);
	},

	async diagnose(mac) {
		const report = E('pre', { class: 'da-report', tabindex: 0 }, '正在读取设备及运行规则…');
		const retry = E('button', { type: 'button', class: 'btn cbi-button', disabled: '',
			click: () => this.diagnose(mac) }, '重新检查');
		const copy = E('button', { type: 'button', class: 'btn cbi-button', disabled: '', click: () => copyText(report) }, '复制诊断结果');
		const dns = E('button', { type: 'button', class: 'btn cbi-button', disabled: '', click: async () => {
			dns.disabled = true;
			try {
				const { resolved } = checkReply(await checkDNS());
				report.textContent += resolved ? '\n路由器已解析 openwrt.org' : '\n路由器解析 openwrt.org 失败或超时';
			}
			catch (error) { report.textContent += '\n' + error.message; }
		} }, '测试路由器 DNS（openwrt.org）');
		ui.showModal('联网诊断', [report, E('div', { class: 'button-row' }, [retry, copy,
			...(!this.readonly ? [dns] : []),
			E('button', { type: 'button', class: 'btn cbi-button', click: () => {
				ui.hideModal();
				this.logPanel.open = true;
				this.logPanel.scrollIntoView();
			} }, '查看日志'),
			E('button', { type: 'button', class: 'btn cbi-button', click: ui.hideModal }, '关闭')
		])], 'device-access-editor-modal');
		try {
			const [state, devices, changes] = await Promise.all([waitForSync(getStatus), this.readDevices(), uci.changes()]);
			const device = deviceRows(devices, [mac]).find(item => item.mac === mac);
			const rule = state.records?.removed?.[mac] ? '' : deviceRule(policyLists(state), mac);
			const sample = this.trafficSample;
			const lines = [mac, new Date().toLocaleString(),
				devices.connectionError ? '无法读取连接状态' : devices.online[mac] ? '在线' : '当前未检测到在线',
				devices.lastSeen?.[mac] != null ? `上次观察到在线　约 ${devices.lastSeen[mac]} 分钟前` : '',
				'接入网络　' + (zoneNames[device?.currentZone] || '未知'),
				devices.ssids[mac] ? 'Wi-Fi　' + devices.ssids[mac] : '',
				...[...(device?.addresses || [])].filter(ip => ip.includes(':')).map(ip => 'IPv6　' + ip),
				...addressDetails(device),
				devices.bindingError ? '无法读取 DHCP 绑定' : '',
				device?.current && device.bindingIP && device.current !== device.bindingIP ? '当前 IPv4 与绑定不同，请检查租约' : '',
				'生效配置　' + (state.enabled ? model.permission(rule, state.mode) : '联网控制已关闭'),
				'配置版本　' + state.revision,
				this.hasUnsavedEdits() ? '页面有未保存的编辑' : '',
				changes.device_access?.length || changes.dhcp?.length ? 'LuCI 有待应用的联网或 DHCP 更改' : '',
				'运行状态　' + (ruleStatus[state.rule_status] || '请更新后端后重试'),
				'路由器默认路由　' + model.uplinks(devices.interfaces),
				state.health ? '最近系统采样　' + state.health : '',
				sample?.elapsed_ms != null ? `最近网速采样　${sample.elapsed_ms} ms，锁等待 ${sample.lock_ms} ms` : ''
			];
			report.textContent = lines.filter(Boolean).join('\n');
			copy.disabled = false;
			dns.disabled = false;
		}
		catch (error) { report.textContent = error.message; }
		finally { retry.disabled = false; }
	},

	networkCell({ effective, network, mac }) {
		const label = networkLabels[effective];
		return E('td', { class: 'td device-access-access' }, E('div', { class: 'da-network-summary' }, [
			E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, '联网配置'),
			E('span', {
				class: 'device-access-pill da-network-current', 'data-tone': effective, 'data-network': network
			}, network === 'default' ? `${networkLabels.default}（${label}）` : label),
			E('button', { type: 'button', class: 'da-diagnose', click: () => this.diagnose(mac),
				'aria-label': mac + ' 联网诊断' }, '诊断')
		]));
	},

	operationCell(device) {
		const { mac, bound } = device;
		const name = device.name || mac;
		const editable = !this.readonly && !this.working;
		const ruleSelect = E('select', {
			class: 'cbi-input-select device-access-control da-rule-select',
			disabled: !editable ? '' : null,
			'aria-label': `${name} · 联网设置`,
			'data-rule-mac': mac,
			change: event => {
				const rule = event.target.value;
				this.recordEdit(() => {
					this.configureDevice(mac);
					this.setDeviceRule(mac, rule);
				});
				ruleSelect.value = '';
				this.drawTable(device);
			}
		}, [
			E('option', { value: '', disabled: '', hidden: '', selected: '' }, '联网设置'),
			...this.ruleOptions()
		]);
		const controls = E('div', { class: 'da-network-controls' }, [
			selectControl(ruleSelect),
			E('button', {
				type: 'button', class: 'btn cbi-button device-access-control',
				disabled: !editable ? '' : null,
				'aria-label': `${name}的设备策略`, 'data-policy-mac': mac,
				click: () => this.showDevicePolicy({ device })
			}, '编辑'),
			...(!this.readonly && !this.devices.bindingError && device.configured && !bound ? [this.removeButton(device)] : [])
		]);
		return E('td', { class: 'td device-access-operations' }, [
			E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, '操作'),
			controls
		]);
	},

	removeButton(device) {
		return E('button', {
			type: 'button', class: 'btn cbi-button device-access-remove',
			disabled: this.working ? '' : null,
			'aria-label': `删除 ${device.name || device.mac}`,
			click: () => this.removeRecord(device)
		}, '删除');
	},

	setFollowed(macs, follow) {
		const next = new Set(this.followed.keys());
		for (const mac of macs) {
			if (follow)
				next.add(mac);
			else
				next.delete(mac);
		}
		const mode = !next.size ? 'normal' : this.followCount ? this.followMode : 'pinned';
		this.followed = followOrder(next);
		storePreference('followed', [...next].join(','));
		this.setFollowMode(mode);
	},

	setFollowMode(mode) {
		this.followMode = mode;
		storePreference('follow-mode', mode);
	},

	updateFollowMenu() {
		const count = [...this.followed.keys()].filter(mac => this.devicesByMac.has(mac)).length;
		this.followCount = count;
		if (!count && this.followMode === 'only')
			this.followMode = 'pinned';
		this.followMenu.hidden = !count;
		this.followSelect.replaceChildren(...Object.entries(followModes).map(([value, label]) =>
			E('option', { value }, `${label} (${count})`)));
		this.followSelect.value = this.followMode;
	},

	pinRank(mac) {
		return this.followMode === 'pinned' ? this.followed.get(mac) ?? this.followed.size : 0;
	},

	sharedBindingBadge(device) {
		const groups = device.sharedBindings;
		return E('button', {
			type: 'button', class: 'da-shared-binding', 'aria-haspopup': 'dialog',
			title: '查看绑定到同一静态 IP 的 MAC 地址',
			click: () => ui.showModal('多个 MAC 共用静态 IP', [
				...groups.flatMap(({ ip, macs }) => [
					E('strong', [ip]),
					E('ul', [...macs].map(mac => E('li', [E('code', [mac]), mac === device.mac ? '（当前行）' : '',
						this.devices.online[mac] ? ' 在线' : ' 离线'])))
				]),
				E('p', '请确保同一时间只有一个 MAC 使用该 IP。每个 MAC 的联网权限和关注状态单独设置。'),
				E('div', { class: 'right' }, E('button', {
					type: 'button', class: 'btn cbi-button', click: () => ui.hideModal()
				}, '关闭'))
			])
		}, groups.length === 1 ? `${groups[0].macs.size} 个 MAC` : '多个 MAC');
	},

	deviceTitle(device) {
		const { mac, name, secondaryName } = device;
		const followed = this.followed.has(mac);
		const action = followed ? '取消关注' : '关注';
		return E('span', { class: 'da-device-title' }, [
			E('button', {
				type: 'button', class: 'da-star', title: action, 'data-follow-mac': mac,
				'aria-label': `${action} ${name || mac}`, 'aria-pressed': String(followed),
				disabled: this.working ? '' : null,
				click: event => {
					this.setFollowed([mac], !followed);
					this.drawTable();
					if (!event.detail) {
						const star = this.table.querySelector(`[data-device-mac="${mac}"] .da-star`);
						(star || this.followSelect).focus();
					}
				}
			}, toolbarIcon('star')),
			E('span', [
				name || '—',
				...(device.zone === 'guest' ? [E('span', { class: 'da-guest' }, '访客')] : []),
				...(device.sharedBindings ? [this.sharedBindingBadge(device)] : []),
				...(secondaryName ? [E('span', { class: 'da-dhcp-name' }, [`(${secondaryName})`])] : [])
			])
		]);
	},

	resetTraffic() {
		this.slowSample = false;
		this.trafficFailures = 0;
		this.trafficPaused = false;
		this.trafficSample = this.rates = null;
		this.trafficMessage = '';
	},

	setTrafficEnabled(enabled) {
		this.trafficEnabled = enabled;
		this.state.traffic_enabled = enabled;
		this.resetTraffic();
		if (trafficSorts[this.sortKey])
			this.sortKey = null;
		if (!this.working)
			this.draw();
		this.scheduleTraffic(0);
	},

	trafficSetting() {
		const toggle = E('input', { type: 'checkbox', role: 'switch', 'aria-describedby': 'device-access-traffic-note', change: async () => {
			toggle.disabled = true;
			try {
				const reply = checkReply(await setTraffic(toggle.checked));
				this.setTrafficEnabled(reply.enabled);
			}
			catch (error) {
				toggle.checked = this.trafficEnabled;
				toggle.disabled = false;
				ui.addNotification(null, E('p', [error.message]), 'danger');
			}
		} });
		toggle.checked = this.trafficEnabled;
		toggle.disabled = this.working || this.readonly;
		return E('div', { class: 'device-access-toolbar' }, [
			refreshSwitch(toggle, '实时网速'),
			E('span', { id: 'device-access-traffic-note', class: 'device-access-note' }, '即时生效')
		]);
	},

	trafficBar() {
		const interval = E('select', {
			class: 'cbi-input-select device-access-control', 'aria-label': '网速刷新间隔',
			change: () => {
				this.trafficInterval = Number(interval.value);
				this.slowSample = false;
				storePreference('traffic-interval', interval.value);
				this.scheduleTraffic();
			}
		}, trafficIntervals.map(seconds => E('option', { value: seconds }, `每 ${seconds} 秒`)));
		interval.value = String(this.trafficInterval);
		const sort = this.trafficSort = E('select', {
			class: 'cbi-input-select device-access-control', 'aria-label': '网速排序',
			change: () => this.setSort(sort.value || null, -1)
		}, [E('option', { value: '' }, '网速排序'),
			...Object.entries(trafficSorts).map(([key, label]) => E('option', { value: key }, label))]);
		sort.value = trafficSorts[this.sortKey] ? this.sortKey : '';
		sort.disabled = interval.disabled = this.working;
		const totals = label => E('div', { class: 'da-traffic-totals', 'aria-label': label }, [
			label, ...['下载', '上传'].map((title, index) => E('strong', { class: 'da-rate', title }, [
				index ? '↑ ' : '↓ ', E('span', { class: 'da-direction' }, `${title} `), E('span')
			]))
		]);
		this.totalRates = totals('全部合计');
		this.followRates = totals('关注合计');
		this.trafficRetry = E('button', {
			type: 'button', class: 'btn cbi-button', hidden: '', click: () => {
				this.resetTraffic();
				this.updateRates();
				this.scheduleTraffic(0);
			}
		}, '重试网速');
		return E('div', { class: 'da-traffic-bar' }, [
			E('div', { class: 'da-totals-group' }, [this.totalRates, this.followRates]),
			E('div', { class: 'da-traffic-options' }, [this.trafficRetry, selectControl(interval), selectControl(sort)])
		]);
	},

	updateRates() {
		if (!this.trafficEnabled)
			return;
		const total = { down: 0, up: 0 };
		const followed = { down: 0, up: 0 };
		const display = (nodes, rate, summary) => {
			for (const [index, direction] of ['down', 'up'].entries()) {
				const value = rate?.[direction];
				if (summary)
					nodes[index].lastElementChild.textContent = formatRate(value);
				else
					nodes[index].textContent = (index ? '↑ ' : '↓ ') + formatRate(value);
				nodes[index].dataset.active = value ? direction : '';
			}
		};
		for (const [mac, rate] of this.rates ?? []) {
			total.down += rate.down;
			total.up += rate.up;
			if (this.followed.has(mac) && this.devicesByMac.has(mac)) {
				followed.down += rate.down;
				followed.up += rate.up;
			}
		}
		display(this.totalRates.children, this.rates && total, true);
		this.followRates.hidden = this.followMode !== 'only';
		if (!this.followRates.hidden)
			display(this.followRates.children, this.rates && followed, true);
		for (const [mac, nodes] of this.rateCells) {
			const rate = this.rates?.get(mac);
			const active = rate?.down || rate?.up || this.devices.online[mac] || this.devices.connections[mac] === 'wireless';
			display(nodes, this.rates && active ? rate ?? { down: 0, up: 0 } : null, false);
		}
		this.trafficRetry.hidden = !this.trafficPaused;
		this.trafficRetry.disabled = this.working || !!this.trafficRequest;
		const message = this.trafficMessage || (this.rates ? '' : '正在采样…');
		if (this.trafficNotice.textContent !== message)
			this.trafficNotice.title = this.trafficNotice.textContent = message;
	},

	scheduleTraffic(delay = (this.slowSample ? 5 : this.trafficInterval) * 1000) {
		window.clearTimeout(this.trafficTimer);
		this.trafficTimer = null;
		if (!this.trafficEnabled || document.hidden || this.trafficPaused)
			return;
		// Visibility and switch changes invalidate any pending response.
		const timer = this.trafficTimer = window.setTimeout(async () => {
			if (!this.content.isConnected)
				return;
			if (document.hidden)
				return;
			if (this.working) {
				this.trafficSample = this.rates = null;
				this.updateRates();
				this.scheduleTraffic();
				return;
			}
			// Never overlap requests, even across tab switches and interval changes.
			const baseline = this.trafficSample;
			const watchdog = window.setTimeout(() => {
				if (this.trafficTimer !== timer || !this.content.isConnected)
					return;
				this.trafficPaused = true;
				this.trafficSample = this.rates = null;
				this.trafficMessage = '网速请求超时，已暂停';
				this.updateRates();
			}, trafficWaitMs);
			try {
				if (this.trafficRequest) {
					await this.trafficRequest.catch(() => {});
					return;
				}
				this.trafficRequest = getTraffic().finally(() => { this.trafficRequest = null; });
				const sample = checkReply(await this.trafficRequest);
				if (this.trafficTimer !== timer || this.trafficPaused || !this.content.isConnected)
					return;
				if (sample.enabled === false) {
					this.setTrafficEnabled(false);
					return;
				}
				this.rates = model.trafficRates(baseline, sample);
				this.trafficSample = sample;
				this.slowSample = sample.elapsed_ms >= 2000 && this.trafficInterval < 5;
				this.trafficFailures = 0;
				const unmapped = this.rates && Object.entries(sample.counters).some(([key, [mac, down]]) =>
					!mac && down > (baseline.counters[key]?.[1] ?? 0));
				this.trafficMessage = unmapped && sample.warning ? '流量分载开启，部分下载未匹配'
					: sample.warning || (unmapped ? '部分下载流量未匹配到设备' : '');
				if (this.slowSample)
					this.trafficMessage += ' 采样较慢，下次刷新间隔 5 秒。';
			}
			catch (error) {
				if (this.trafficTimer !== timer || this.trafficPaused)
					return;
				this.trafficSample = this.rates = null;
				this.trafficPaused = ++this.trafficFailures >= trafficFailureLimit;
				this.trafficMessage = this.trafficPaused ? '连续读取网速失败，已暂停' : (error.message || '暂时无法读取网速。');
			}
			finally {
				window.clearTimeout(watchdog);
				if (this.trafficPaused && this.content.isConnected)
					this.updateRates();
				if (this.trafficTimer === timer && this.content.isConnected)
					this.scheduleTraffic();
			}
			if (!this.content.isConnected)
				return;
			this.updateRates();
			// Only move rows when the user explicitly requests live ranking.
			if (this.rates && trafficSorts[this.sortKey] && !this.table.matches(':hover, :focus-within')) {
				const rows = [...this.table.rows].filter(row => row.dataset.deviceMac);
				rows.sort((a, b) => this.pinRank(a.dataset.deviceMac) - this.pinRank(b.dataset.deviceMac) ||
					this.speed(b.dataset.deviceMac) - this.speed(a.dataset.deviceMac));
				rows.forEach((row, i) => {
					const next = this.table.rows[i + 1];
					if (next !== row)
						next.parentNode.insertBefore(row, next);
				});
			}
		}, delay);
	},

	speed(mac) {
		const rate = this.rates?.get(mac);
		return rate ? (this.sortKey === 'combined' ? rate.down + rate.up : rate[this.sortKey]) : 0;
	},

	setSort(key, direction) {
		this.sortKey = key;
		if (this.trafficSort)
			this.trafficSort.value = trafficSorts[key] ? key : '';
		this.sortDirection = direction;
		for (const [field, select] of Object.entries(this.sortSelects))
			select.value = field === key ? String(direction) : '';
		this.drawTable();
	},
	sortHeader(key, title) {
		const active = this.sortKey === key;
		const ascending = this.sortDirection === 1;
		const arrow = active ? (ascending ? '▲' : '▼') : '↕';
		const button = E('button', {
			type: 'button',
			class: 'device-access-sort',
			click: () => {
				this.setSort(key, active ? -this.sortDirection : 1);
				this.table.querySelector(`[data-sort-key="${key}"]`)?.focus();
			},
			'data-sort-key': key,
			disabled: this.working ? '' : null,
			'aria-label': title,
			title: '点击切换排序方向'
		}, [title, E('span', { 'aria-hidden': 'true' }, arrow)]);
		return E('th', {
			class: 'th',
			scope: 'col',
			'data-column': key,
			'aria-sort': active ? (ascending ? 'ascending' : 'descending') : 'none'
		}, button);
	},

	drawTable(changedDevice) {
		const query = normalizeMac(this.search) || this.search.trim().toLowerCase();
		const { connections, online, ssids, lastConnections, lastSsids } = this.devices;
		const configured = [...this.manualMacs, ...this.selections.default, ...this.selections.whitelist,
			...this.selections.blacklist, ...Object.keys(this.records.names)];
		const listed = configured.filter(mac => !this.records.removed[mac]);
		this.editorHosts = this.devices.hosts;
		const allDevices = deviceRows({ ...this.devices, hosts: this.editorHosts }, listed);
		this.devicesByMac = new Map(allDevices.map(device => [device.mac, device]));
		this.updateFollowMenu();
		const filtered = this.followMode === 'only' || query || this.presenceFilter || this.connectionFilter ||
			this.networkFilter || this.sourceFilter || this.zoneFilter;
		const defaultNetwork = this.mode === 'deny' ? 'restricted' : 'allowed';
		const devices = allDevices.map(device => {
			const presence = online[device.mac] === true ? 'online' : 'offline';
			const last = presence === 'offline' ? lastConnections[device.mac] : null;
			const connection = last ?? connections[device.mac] ?? 'unknown';
			const ssid = connection === 'wireless' ? (last ? lastSsids : ssids)[device.mac] : '';
			const active = !this.records.removed[device.mac];
			const rule = active ? deviceRule(this.selections, device.mac) : '';
			const network = rule === 'whitelist' ? 'allowed' : rule === 'blacklist' ? 'restricted' : 'default';
			const manualName = active ? this.records.names[device.mac] : '';
			const manual = active && this.manualMacs.has(device.mac);
			return {
				...device,
				manual, manualName, configured: Boolean(manual || rule || manualName),
				source: device.bound ? 'dhcp' : manual ? 'manual' : 'router',
				name: manualName || device.name,
				secondaryName: manualName && manualName.trim().toLowerCase() !== device.bindingName.toLowerCase() ? device.bindingName : '',
				detectedName: device.name,
				presence, connection, ssid, rule, network,
				effective: network === 'default' ? defaultNetwork : network,
				ip: device.primary,
				connectionLabel: ssid || connectionNames.get(connection) || '未知'
			};
		});

		this.updateConnectionChoices(devices);
		for (const mac of this.batchSelection) {
			if (!this.devicesByMac.has(mac))
				this.batchSelection.delete(mac);
		}

		const counts = {
			total: devices.length,
			wireless: 0, wired: 0, online: 0, offline: 0, default: 0, allowed: 0, restricted: 0
		};
		for (const device of devices) {
			if (device.presence === 'online' && connectionNames.has(device.connection))
				counts[device.connection]++;
			counts[device.presence]++;
			if (device.network === 'default')
				counts.default++;
			if (device.presence === 'online')
				counts[device.effective]++;
		}
		for (const [key, count] of Object.entries(counts))
			this.statValues[key].textContent = String(count);

		const rows = devices.filter(device =>
			(this.followMode !== 'only' || this.followed.has(device.mac)) &&
			(!this.presenceFilter || device.presence === this.presenceFilter) &&
			(!this.networkFilter || device.network === this.networkFilter || 'effective-' + device.effective === this.networkFilter) &&
			(!this.zoneFilter || (device.zone || 'unknown') === this.zoneFilter) &&
			(!this.sourceFilter || device.source === this.sourceFilter) &&
			(!this.connectionFilter || device.connection === this.connectionFilter ||
				(device.connection === 'wireless' && device.ssid && `ssid:${device.ssid}` === this.connectionFilter)) &&
			[device.name, device.secondaryName, device.mac, device.ssid, zoneNames[device.zone] || '', device.primary, device.sharedBindings ? '多个 MAC' : '', ...device.addresses]
				.join(' ').toLowerCase().includes(query));

		if (this.sortKey || this.followMode === 'pinned') {
			const { sortKey, sortDirection } = this;
			const networkOrder = { restricted: 0, default: 1, allowed: 2 };
			const sourceOrder = Object.keys(sourceLabels);
			rows.sort((a, b) => {
				const rank = this.pinRank(a.mac) - this.pinRank(b.mac);
				if (rank || !sortKey)
					return rank;
				if (trafficSorts[sortKey])
					return sortDirection * (this.speed(a.mac) - this.speed(b.mac));
				if (sortKey === 'source')
					return sortDirection * (sourceOrder.indexOf(a.source) - sourceOrder.indexOf(b.source));
				if (sortKey === 'network')
					return sortDirection * (networkOrder[a.network] - networkOrder[b.network]) ||
						tableCollator.compare(a.name, b.name);
				return sortDirection * tableCollator.compare(String(a[sortKey] ?? ''), String(b[sortKey] ?? ''));
			});
		}

		// Keep the live select in place when a rule change leaves the row in the same position.
		if (changedDevice) {
			const index = rows.findIndex(device => device.mac === changedDevice.mac);
			const row = this.table.rows[index + 1];
			if (index >= 0 && row?.dataset.deviceMac === changedDevice.mac) {
				const newlyConfigured = !changedDevice.configured && rows[index].configured;
				Object.assign(changedDevice, rows[index]);
				row.querySelector('.device-access-access').replaceWith(this.networkCell(changedDevice));
				if (newlyConfigured && !changedDevice.bound && !this.devices.bindingError)
					row.querySelector('.da-network-controls').append(this.removeButton(changedDevice));
				return;
			}
		}

		this.rowCheckboxes = new Map();
		this.rateCells = new Map();
		this.selectAllButton.textContent = filtered ? '全选筛选结果' : '全选';
		this.clearAllButton.textContent = '取消选择';
		this.table.replaceChildren(
			E('tr', { class: 'tr table-titles' }, [
				...(this.batchActive ? [E('th', { class: 'th device-access-membership', scope: 'col' }, '选择')] : []),
				...[
					['presence', '在线状态'], ['name', '主机名'], ['mac', 'MAC 地址'],
					['ip', 'IP 地址'], ['connectionLabel', '连接方式']
				].map(([key, title]) => this.sortHeader(key, title)),
				...(this.trafficEnabled ? [E('th', { class: 'th da-speed-column', scope: 'col' }, '实时网速')] : []),
				this.sortHeader('source', '设备来源'),
				this.sortHeader('network', '联网配置'),
				E('th', { class: 'th device-access-operations', scope: 'col' }, '操作')
			]),
			...rows.map(device => {
				const cells = [];
				if (this.batchActive) {
					const input = E('input', {
						type: 'checkbox', 'aria-label': `选择 ${device.name || device.mac}`
					});
					input.checked = this.batchSelection.has(device.mac);
					input.disabled = this.working || this.readonly;
					this.rowCheckboxes.set(device.mac, input);
					input.addEventListener('change', () => {
						this.selectDevice(device.mac, input.checked);
						this.updateActions();
					});
					cells.push(E('td', { class: 'td device-access-membership' },
						E('label', { class: 'device-access-checkbox' }, [
							input,
							E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, '选择')
						])));
				}
				const { presence, connection } = device;
				if (this.trafficEnabled)
					this.rateCells.set(device.mac, ['下载', '上传'].map(title => E('span', { class: 'da-rate', title })));
				const pinned = this.followMode === 'pinned' && this.followed.has(device.mac);
				return E('tr', { class: `tr device-access-device${pinned ? ' da-pinned' : ''}`, 'data-device-mac': device.mac }, [
					...cells,
					E('td', { class: 'td device-access-presence' },
						E('span', { class: 'device-access-pill', 'data-tone': presence }, presenceNames.get(presence))),
					E('td', { class: 'td device-access-name' }, this.deviceTitle(device)),
					E('td', { class: 'td device-access-address device-access-mac' }, [
						E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, 'MAC'), device.mac
					]),
					E('td', { class: 'td device-access-address device-access-ip' }, [
						E('span', { class: 'device-access-mobile-label', 'aria-hidden': 'true' }, 'IP'),
						addressList(device)
					]),
					E('td', {
						class: 'td device-access-connection',
						title: connection === 'wired'
							? '路由器从有线 LAN 侧看到该设备，设备也可能通过下游 AP 的 Wi-Fi 接入。'
							: null
					}, E('span', {
						class: 'device-access-pill',
						'data-tone': connection
					}, [device.connectionLabel])),
					...(this.trafficEnabled ? [E('td', { class: 'td da-traffic' }, this.rateCells.get(device.mac))] : []),
					this.sourceCell(device), this.networkCell(device), this.operationCell(device)
				]);
			}),
			...(!rows.length ? [E('tr', { class: 'tr' }, [
				E('td', { class: 'td device-access-empty', colspan: 8 + Number(this.batchActive) + Number(this.trafficEnabled) }, filtered ? '没有匹配的设备。' : '暂无设备。可手动添加 MAC 地址。')
			])] : [])
		);
		this.updateRates();
		if (changedDevice)
			this.table.querySelector(`[data-rule-mac="${changedDevice.mac}"]`)?.focus({ preventScroll: true });
		this.updateActions();
	},

	updateConnectionChoices(devices) {
		const names = new Set(devices.map(device => device.ssid).filter(Boolean));
		if (this.connectionFilter.startsWith('ssid:'))
			names.add(this.connectionFilter.slice(5));
		dom.content(this.connectionChoices, [...names].sort(tableCollator.compare)
			.map(ssid => E('option', { value: `ssid:${ssid}` }, [ssid])));
		this.connectionSelect.value = this.connectionFilter;
	},

	updateDeviceView() {
		const focused = document.activeElement;
		const focusedMac = [...this.rowCheckboxes].find(([, input]) => input === focused)?.[0];
		const sortKey = focused?.dataset?.sortKey;
		const controlKey = focused?.dataset?.followMac ? 'follow' : focused?.dataset?.policyMac ? 'policy' : 'rule';
		const controlMac = focused?.dataset?.followMac ?? focused?.dataset?.policyMac ?? focused?.dataset?.ruleMac;
		this.leaseError.hidden = !this.devices.leaseError;
		this.bindingError.hidden = !this.devices.bindingError;
		this.connectionError.hidden = !this.devices.connectionError;
		this.drawTable();
		if (focusedMac)
			this.rowCheckboxes.get(focusedMac)?.focus({ preventScroll: true });
		if (sortKey)
			this.table.querySelector(`[data-sort-key="${sortKey}"]`)?.focus({ preventScroll: true });
		if (controlMac)
			this.table.querySelector(`[data-${controlKey}-mac="${controlMac}"]`)?.focus({ preventScroll: true });
	},

	draw() {
		const state = this.state;
		this.policyStatus = E('span', { id: 'device-access-policy-status', class: 'device-access-pill' });
		const manualSupported = Array.isArray(state.manual_macs);
		const enabled = E('input', {
			id: 'device-access-enabled',
			'aria-describedby': 'device-access-policy-status',
			type: 'checkbox',
			change: event => {
				const enabled = event.target.checked;
				this.recordEdit(() => { this.enabled = enabled; });
			}
		});
		enabled.checked = this.enabled;
		enabled.disabled = this.working || this.readonly;
		const modeSelect = E('select', {
			id: 'device-access-mode',
			class: 'cbi-input-select device-access-control',
			change: event => {
				const mode = event.target.value;
				this.recordEdit(() => { this.mode = mode; });
				this.drawTable();
			}
		}, Object.entries(policyModes).map(([value, { label }]) => E('option', { value }, label)));
		modeSelect.value = this.mode;
		modeSelect.disabled = this.working || this.readonly;
		const search = E('input', {
			type: 'search',
			placeholder: '设备名、MAC、IP、Wi-Fi',
			'aria-label': '搜索设备',
			class: 'device-access-control device-access-search',
			value: this.search,
			input: event => {
				this.search = event.target.value;
				this.drawTable();
			}
		});
		search.disabled = this.working;
		const presenceSelect = E('select', {
			'aria-label': '在线状态',
			class: 'cbi-input-select device-access-control',
			change: event => {
				this.presenceFilter = event.target.value;
				this.drawTable();
			}
		}, [
			E('option', { value: '' }, '全部'),
			...Array.from(presenceNames, ([value, label]) => E('option', { value }, label))
		]);
		presenceSelect.value = this.presenceFilter;
		presenceSelect.disabled = this.working;
		this.connectionChoices = E('optgroup', { label: 'Wi-Fi 名称' });
		const connectionSelect = this.connectionSelect = E('select', {
			class: 'cbi-input-select device-access-control',
			change: event => {
				this.connectionFilter = event.target.value;
				this.drawTable();
			}
		}, [
			E('option', { value: '' }, '全部'),
			...Array.from(connectionNames, ([value, label]) => E('option', { value }, label)),
			E('option', { value: 'unknown' }, '未知'),
			this.connectionChoices
		]);
		connectionSelect.disabled = this.working;
		const zoneSelect = E('select', {
			'aria-label': '接入网络', class: 'cbi-input-select device-access-control',
			change: event => {
				this.zoneFilter = event.target.value;
				this.drawTable();
			}
		}, Object.entries({ '': '全部', ...zoneNames, unknown: '未知' }).map(([value, label]) => E('option', { value }, label)));
		zoneSelect.value = this.zoneFilter;
		zoneSelect.disabled = this.working;
		const sourceSelect = E('select', {
			'aria-label': '设备来源',
			class: 'cbi-input-select device-access-control',
			change: event => {
				this.sourceFilter = event.target.value;
				this.drawTable();
			}
		}, [
			E('option', { value: '' }, '全部来源'),
			...Object.entries(sourceLabels).map(([value, label]) => E('option', { value }, label))
		]);
		sourceSelect.value = this.sourceFilter;
		sourceSelect.disabled = this.working;
		const networkSelect = this.networkSelect = E('select', {
			id: 'device-access-network-filter',
			'aria-label': '联网配置筛选',
			class: 'cbi-input-select device-access-control',
			change: event => {
				this.networkFilter = event.target.value;
				this.drawTable();
			}
		}, [
			E('option', { value: '' }, '全部'),
			...Object.entries(networkLabels).map(([value, label]) => E('option', { value }, label)),
			E('option', { value: 'effective-allowed' }, '最终允许'),
			E('option', { value: 'effective-restricted' }, '最终禁止')
		]);
		networkSelect.value = this.networkFilter;
		networkSelect.disabled = this.working;
		this.sortSelects = {};
		const compactSort = (key, label, ascending, descending) => {
			const select = this.sortSelects[key] = E('select', {
				id: `da-${key}-sort`, 'aria-label': label,
				class: 'cbi-input-select device-access-control',
				change: ({ target }) => this.setSort(target.value ? key : null, Number(target.value) || 1)
			}, [
				E('option', { value: '' }, '默认排序'),
				E('option', { value: '1' }, ascending),
				E('option', { value: '-1' }, descending)
			]);
			select.value = this.sortKey === key ? String(this.sortDirection) : '';
			select.disabled = this.working;
			return E('label', { class: 'device-access-filter da-compact-sort', for: select.id }, [label, selectControl(select)]);
		};
		const clearFilters = this.clearDeviceFilters = () => {
			this.search = search.value = '';
			this.presenceFilter = presenceSelect.value = '';
			this.connectionFilter = connectionSelect.value = '';
			this.networkFilter = networkSelect.value = '';
			this.zoneFilter = zoneSelect.value = '';
			this.sourceFilter = sourceSelect.value = '';
			this.drawTable();
		};
		const addButton = this.addDeviceButton = E('button', {
			type: 'button',
			class: 'btn cbi-button device-access-control device-access-add',
			click: () => this.showDevicePolicy()
		}, [toolbarIcon('circle-plus'), '添加设备']);
		addButton.disabled = this.working || this.readonly || !manualSupported;
		this.followSelect = E('select', {
			class: 'cbi-input-select device-access-control', 'aria-label': '关注设备显示方式',
			disabled: this.working ? '' : null,
			change: event => {
				this.setFollowMode(event.target.value);
				this.drawTable();
			}
		});
		this.followMenu = selectControl(this.followSelect);
		this.trafficNotice = E('span', { class: 'da-traffic-message', role: 'status' });
		const refresh = this.refreshButton = E('button', {
			type: 'button',
			class: 'btn cbi-button device-access-control',
			click: () => this.checkRules()
		}, [toolbarIcon('refresh-cw'), '刷新设备与规则']);
		refresh.disabled = this.working || !!this.refreshing;
		const autoRefresh = E('input', {
			type: 'checkbox', role: 'switch',
			change: event => {
				this.autoRefresh = event.target.checked;
				storePreference('auto-refresh', this.autoRefresh ? 'on' : 'off');
				this.scheduleOnlineRefresh();
			}
		});
		autoRefresh.checked = this.autoRefresh;
		autoRefresh.disabled = this.working;
		const settings = E('button', {
			type: 'button', class: 'btn cbi-button device-access-control',
			click: () => this.showSettings()
		}, '设置');
		settings.disabled = this.working;
		const update = E('button', {
			type: 'button', class: 'btn cbi-button device-access-control',
			click: () => this.showUpdate()
		}, '插件更新');
		update.disabled = this.working;
		this.progressText = E('span', { role: 'status' });
		this.progressBar = E('progress', { 'aria-label': '操作进度' });
		const progress = this.progress = E('div', { class: 'device-access-progress' }, [this.progressText, this.progressBar]);
		progress.hidden = !this.working;
		this.leaseError = E('p', '暂时无法读取 DHCP 租约。');
		this.leaseError.hidden = !this.devices.leaseError;
		this.bindingError = E('p', '暂时无法读取 DHCP 静态绑定。');
		this.bindingError.hidden = !this.devices.bindingError;
		this.connectionError = E('p', '暂时无法读取设备的在线状态和连接方式。');
		this.connectionError.hidden = !this.devices.connectionError;
		this.statValues = {};
		const deviceStats = E('dl', {
			'aria-label': '设备统计',
			class: 'device-access-stats'
		}, [
			['total', '设备总数'],
			['wireless', '无线接入'],
			['wired', '有线接入'],
			['online', '在线'],
			['offline', '离线'],
			['default', networkLabels.default],
			['allowed', '在线·允许'],
			['restricted', '在线·禁止']
		].map(([key, label]) => {
			const value = E('button', { type: 'button', class: 'da-stat-filter', 'aria-label': '筛选' + label,
				disabled: this.working ? '' : null, click: () => {
					if (this.followMode === 'only')
						this.setFollowMode('pinned');
					this.search = search.value = '';
					this.sourceFilter = sourceSelect.value = '';
					this.zoneFilter = zoneSelect.value = '';
					this.connectionFilter = connectionSelect.value = ['wired', 'wireless'].includes(key) ? key : '';
					this.presenceFilter = presenceSelect.value = key === 'offline' ? 'offline' :
						['total', 'default'].includes(key) ? '' : 'online';
					this.networkFilter = networkSelect.value = key === 'default' ? key :
						['allowed', 'restricted'].includes(key) ? 'effective-' + key : '';
					this.drawTable();
				} });
			this.statValues[key] = value;
			return E('div', { class: 'device-access-stat', 'data-tone': key }, [
				E('span', { class: 'device-access-stat-icon', 'aria-hidden': 'true' },
					key === 'default' ? toolbarIcon('sliders-horizontal') : null),
				E('dt', label), E('dd', [value])
			]);
		}));
		this.table = E('table', { class: state.enabled ? 'table' : 'table device-access-policy-off' });
		this.selectAllButton = E('button', {
			type: 'button',
			class: 'btn cbi-button device-access-control',
			click: () => this.selectVisible(true)
		});
		this.clearAllButton = E('button', {
			type: 'button',
			class: 'btn cbi-button device-access-control',
			click: () => this.selectVisible(false)
		});
		this.selectionCount = E('span', { role: 'status', class: 'device-access-count' });
		this.batchButtonLabel = E('span');
		this.batchButton = E('button', {
			type: 'button', class: 'btn cbi-button device-access-control da-batch-toggle',
			click: () => this.setBatchActive(!this.batchActive)
		}, [toolbarIcon('list-checks'), this.batchButtonLabel]);
		this.batchRuleButtons = Object.entries(ruleChoices).map(([action, label]) => E('button', {
			type: 'button', class: 'btn cbi-button device-access-control', 'data-rule': action,
			click: () => this.applyBatchRule(action)
		}, label));
		const followAction = (follow, label) => E('button', {
			type: 'button', class: 'btn cbi-button device-access-control',
			click: () => {
				this.setFollowed(this.batchSelection, follow);
				this.setBatchActive(false);
			}
		}, label);
		this.followButton = followAction(true, '关注');
		this.unfollowButton = followAction(false, '取消关注');
		this.batchToolbar = E('div', { class: 'device-access-toolbar', role: 'group', 'aria-label': '批量操作' }, [
			this.selectAllButton, this.clearAllButton, this.followButton, this.unfollowButton,
			this.selectionCount, ...this.batchRuleButtons
		]);
		this.batchStatus = E('span', { role: 'status', class: 'device-access-note' });

		dom.content(this.content, [
			E('p', { class: 'device-access-about' }, [
				E('span', '管理设备上网权限，查看实时网速。'),
				E('a', {
					href: 'https://github.com/jw10126121/luci-app-lin-device-access',
					target: '_blank', rel: 'noopener noreferrer',
					'aria-label': '在新标签页打开 GitHub 项目主页'
				}, 'GitHub ↗')
			]),
			E('section', { class: 'device-access-panel device-access-settings', 'aria-labelledby': 'device-access-settings' }, [
				E('div', { class: 'device-access-settings-heading' }, [
					E('div', { class: 'device-access-settings-title' }, [
						E('h3', { id: 'device-access-settings' }, '全局设置'),
						E('span', { class: 'device-access-version' }, [`当前版本 ${state.installed_version || '未知'}`])
					]),
					E('div', { class: 'device-access-toolbar' }, [
						settings, ...(!this.readonly && state.update_supported ? [update] : [])
					])
				]),
				E('div', { class: 'device-access-settings-fields' }, [
					E('div', { class: 'device-access-toolbar' }, [
						E('label', { class: 'device-access-checkbox', for: 'device-access-enabled' }, [enabled, '启用联网控制']),
						this.policyStatus,
						E('button', { type: 'button', class: 'btn cbi-button', disabled: this.working ? '' : null,
							click: () => this.checkRules() }, '重新检查'),
						...(!this.readonly && ['rules_missing', 'snapshot_missing', 'rules_drifted'].includes(state.rule_status)
							? [E('button', { type: 'button', class: 'btn cbi-button', disabled: this.working || this.stale ? '' : null,
								click: () => this.checkRules(true) }, '修复规则')] : [])
					]),
					E('div', { class: 'da-setting' }, [
						E('label', { for: 'device-access-mode' }, '默认模式'),
						selectControl(modeSelect)
					]),
					this.trafficSetting()
				]),
				progress
			]),
			...(!this.hasPermission ? [E('div', { class: 'device-access-warning' }, '当前账号没有修改联网控制配置的权限。')] : []),
			...(!Array.isArray(state.lists?.default) ? [E('div', { class: 'device-access-warning' }, '请更新联网控制后端后再修改配置。')] : []),
			...(state.draft && this.config.draft && !this.readonly ? [E('div', { class: 'device-access-warning' }, [
				'检测到旧版联网控制草稿。' + (this.hasPending || this.hasUnsavedEdits() ? '请先处理当前更改。' : '导入或删除后，点击应用生效。'),
				...[true, false].map(restore => E('button', {
					type: 'button', class: 'btn cbi-button', click: () => this.migrateDraft(restore),
					disabled: this.working || (this.hasPending && !(restore && this.retryImport)) || this.hasUnsavedEdits() ? '' : null
				}, restore ? '导入旧草稿' : '删除旧草稿'))
			])] : []),
			...(needsApply(state) ? [E('div', { class: 'device-access-warning' },
				'无法确认防火墙已按列表执行联网规则。请核对默认模式和设备名单，访客也会按这些规则联网。确认后点击「保存并应用」。'
				+ (state.legacy_nikki ? '迁移时会清理插件生成的旧版 Nikki 规则，服务可用时重启一次。' : ''))] : []),
			...(this.saveError ? [E('div', { class: 'device-access-warning', role: 'alert' }, [
				E('span', [`保存失败。${this.saveError} `]),
				E('button', {
					type: 'button', class: 'btn cbi-button', disabled: this.working ? '' : null,
					click: () => this.saveEdits()
				}, '重试保存')
			])] : []),
			this.leaseError, this.bindingError, this.connectionError,
			deviceStats,
			E('section', { class: 'device-access-panel', 'aria-labelledby': 'device-access-list' }, [
				E('div', { class: 'device-access-list-tools' }, [
					E('div', { class: 'da-list-heading' }, [
						E('h3', { id: 'device-access-list' }, '设备列表'), this.trafficNotice
					]),
					...(this.trafficEnabled ? [this.trafficBar()] : []),
					E('div', { class: 'device-access-toolbar device-access-filters' }, [
						search,
						E('label', { class: 'device-access-filter' }, ['在线状态', selectControl(presenceSelect)]),
						E('label', { class: 'device-access-filter' }, ['连接方式', selectControl(connectionSelect)]),
						E('label', { class: 'device-access-filter' }, ['接入网络', selectControl(zoneSelect)]),
						E('label', { class: 'device-access-filter device-access-source-filter' }, ['设备来源', selectControl(sourceSelect)]),
						E('label', { class: 'device-access-filter', for: networkSelect.id }, ['联网配置', selectControl(networkSelect)]),
						compactSort('source', '设备来源排序', '静态绑定优先', '自动发现优先'),
						compactSort('network', '联网配置排序', '禁网优先', '联网优先'),
						E('button', {
							type: 'button', class: 'btn cbi-button device-access-control',
							disabled: this.working ? '' : null, click: clearFilters
						}, '清除筛选')
					]),
					E('div', { class: 'device-access-toolbar da-list-actions' }, [
						E('div', { class: 'device-access-toolbar da-device-actions' }, [this.batchButton, addButton, this.followMenu]),
						E('div', { class: 'device-access-toolbar da-refresh-actions' }, [
							refresh, refreshSwitch(autoRefresh, '自动刷新连接状态')
						])
					]),
					this.batchStatus,
					this.batchToolbar
				]),
				E('div', {
					class: 'device-access-table-scroll',
					role: 'region', 'aria-label': '设备表格', tabindex: 0
				}, this.table)
			])
		]);
		this.drawTable();
		this.updateFooter();
	},

	showProgress({ stage, step, total }) {
		const numbered = Number.isInteger(step) && Number.isInteger(total) && step > 0 && step <= total;
		this.progressText.textContent = numbered ? `第 ${step} / ${total} 步 · ${stage}` : stage;
		if (numbered) {
			this.progressBar.max = total;
			this.progressBar.value = step - 1;
		}
		else {
			this.progressBar.removeAttribute('value');
		}
	},

	setWorking(working, stage) {
		this.working = working;
		this.updateLogControls();
		this.draw();
		if (stage)
			this.showProgress({ stage });
	},

	async checkRevision() {
		if (!this.state.rule_status || this.working || this.stale || this.checkingRevision)
			return;
		const state = this.state;
		this.checkingRevision = true;
		try {
			const current = checkReply(await getRevision());
			if (state === this.state && current.revision !== state.revision) {
				this.stale = true;
				this.updateFooter();
			}
		}
		catch (error) { /* Retry on the next interval. */ }
		finally { this.checkingRevision = false; }
	},

	async checkRules(repair = false) {
		if (this.working || (repair && (this.readonly || this.stale ||
			!window.confirm('按已生效的配置重新加载联网规则？页面中的修改仍需另行保存并应用。'))))
			return;
		this.setWorking(true, repair ? '正在修复并校验运行规则' : '正在检查运行规则');
		try {
			if (repair)
				checkReply(await repairRules(this.state.revision));
			if (!this.hasUnsavedEdits()) {
				await this.reloadEditor();
				this.stale = false;
			}
			else {
				const [state, devices] = await Promise.all([waitForSync(getStatus), this.readDevices()]);
				this.stale = state.revision !== this.state.revision;
				if (!this.stale)
					this.state = state;
				this.syncTrafficSetting(state.traffic_enabled);
				this.devices = devices;
			}
		}
		catch (error) {
			this.state.rule_status = 'check_failed';
			this.state.migration = true;
			ui.addNotification(null, E('p', [error.message]), 'warning');
		}
		finally {
			this.setWorking(false);
			this.refreshLogs();
		}
	},

	scheduleOnlineRefresh() {
		window.clearTimeout(this.onlineTimer);
		if (!this.autoRefresh)
			return;
		this.onlineTimer = window.setTimeout(async () => {
			if (!this.content.isConnected)
				return;
			if (!document.hidden && !this.working && !this.refreshing && !this.onlineRequest)
				await this.refreshOnline();
			this.scheduleOnlineRefresh();
		}, (this.state.refresh_settings?.connections ?? 30) * 1000);
	},

	async refreshOnline() {
		const previous = this.devices;
		const current = () => previous === this.devices && !this.working && !this.refreshing && this.content.isConnected;
		const request = this.onlineRequest = Promise.all([this.readConnections(), readDiscovery(), getInterfaces().catch(() => null)]);
		try {
			const [next, discovery, interfaces] = await request;
			if (interfaces)
				next.subnets = interfaceSubnets(interfaces);
			if (!current())
				return;
			Object.assign(next, discovery, { leaseError: !discovery.leases });
			const changed = Object.keys(next).some(key => key !== 'lastSeen' && !sameData(next[key], this.devices[key]));
			Object.assign(this.devices, next, { connectionError: false });
			this.connectionError.hidden = true;
			if (changed)
				this.updateDeviceView();
		}
		catch (error) {
			if (!current())
				return;
			this.devices.connectionError = true;
			this.connectionError.hidden = false;
		}
		finally {
			this.onlineRequest = null;
		}
	},

	async refreshDevices() {
		const previous = this.devices;
		if (this.working || this.refreshing === previous)
			return;
		this.refreshing = previous;
		this.refreshButton.disabled = true;
		try {
			await this.onlineRequest?.catch(() => {});
			const devices = await this.readDevices();
			// A save or reset may have replaced the list during this request.
			if (previous !== this.devices || !this.content.isConnected)
				return;
			this.devices = devices;
			this.updateDeviceView();
		}
		catch (error) {
			if (previous === this.devices && this.content.isConnected)
				ui.addNotification(null, E('p', `设备列表刷新失败。${error.message}`), 'warning');
		}
		finally {
			if (this.refreshing === previous) {
				this.refreshing = null;
				this.refreshButton.disabled = this.working;
				this.scheduleOnlineRefresh();
			}
		}
	},

	showApprovalNotice(message) {
		this.approvalNotice?.remove();
		this.approvalNotice = ui.addTimeLimitedNotification(null, E('p', message), 5000, 'info');
	},

	// A session hint is only used to determine reset scope. The actual
	// configuration and the global indicator always come from rpcd.
	setChanges(changes) {
		this.changes = changes;
		const saved = session.getLocalData('device-access-dhcp');
		this.bindingChanges = saved?.rows?.length && changes.dhcp?.length && saved.rows.every(row =>
			changes.dhcp.some(change => sameData(change, row))) ? saved : null;
		if (saved && !this.bindingChanges)
			session.setLocalData('device-access-dhcp', null);
		this.hasPending = !!(changes.device_access?.length || this.bindingChanges);
		ui.changes.renderChangeIndicator(changes);
		this.updateFooter();
	},

	async finishChanges(reset) {
		if (this.working || this.readonly || (!reset && this.stale))
			return;
		if (!reset && this.hasUnsavedEdits() && !await this.saveEdits())
			return;
		this.setWorking(true, '正在检查待应用的更改');
		try {
			if (!reset && needsApply(this.state) && !this.changes.device_access?.length)
				await this.stage(this.editorPolicy(), []);
			const changes = await uci.changes();
			if (!sameData(this.changes.device_access, changes.device_access)) {
				ui.changes.renderChangeIndicator(changes);
				throw new Error('联网控制更改已更新，请刷新页面后重试。');
			}
			this.setChanges(changes);
			const ownDHCP = this.bindingChanges && sameData(changes.dhcp, this.bindingChanges.rows);
			if (reset) {
				if (this.bindingChanges && !ownDHCP) {
					if (window.confirm('DHCP 中还有其他页面的更改，无法单独重置本次绑定。打开 LuCI 更改列表？其中的「撤销」会撤销所有页面的更改。'))
						ui.changes.displayChanges();
					return;
				}
				if ((this.hasPending || this.hasUnsavedEdits()) && !window.confirm(`重置联网控制${ownDHCP ? '和本页的 DHCP 静态绑定' : ''}的更改？`))
					return;
				if (ownDHCP)
					await revertConfig('dhcp');
				if (changes.device_access?.length)
					await revertConfig('device_access');
				await this.reloadEditor();
				this.stale = false;
				this.showApprovalNotice('已重置本页更改。');
				return;
			}
			if (!this.hasPending)
				return;
			if (Object.keys(changes).some(key => changes[key].length && key !== 'device_access' && !(key === 'dhcp' && ownDHCP))) {
				ui.changes.displayChanges();
				return;
			}
			if (this.enabled && this.mode === 'deny' && ![...this.selections.whitelist].some(mac => !this.records.removed[mac]) &&
				!window.confirm('目前没有设备设置为联网。默认禁网后仍可访问 LuCI。继续应用吗？'))
				return;
			if (this.state.rule_status && checkReply(await getRevision()).revision !== this.state.revision)
				throw new Error('配置版本已变化，请核对待应用更改并刷新页面。');
			if (ownDHCP)
				await this.bindingPlan(this.bindingChanges.bindings);
			ui.changes.apply(true);
		}
		catch (error) {
			ui.addNotification(null, E('p', [error.message]), 'danger');
		}
		finally {
			this.setWorking(false);
		}
	},

	syncTrafficSetting(enabled) {
		if (typeof enabled === 'boolean' && enabled !== this.trafficEnabled)
			this.setTrafficEnabled(enabled);
	},

	async reloadEditor() {
		const [state, devices, config, changes] = await this.load();
		this.state = state;
		this.devices = devices;
		this.config = config;
		this.completedBindings = null;
		this.retryImport = false;
		this.setChanges(changes);
		this.resetEditor();
		this.syncTrafficSetting(state.traffic_enabled);
	},

	async bindingPlan(bindings) {
		const devices = await this.readDevices();
		if (devices.bindingError)
			throw new Error('无法读取 DHCP 静态绑定，请刷新后重试。');
		return { devices, plan: planBindings(devices.hosts, bindings, deviceRows(devices, []), devices.subnets, this.state.guest_dhcp) };
	},

	async stage(policy, bindings, removeDraft = false) {
		// A retry can include a successfully acknowledged prefix of a draft import.
		if (this.completedBindings?.length) {
			const completed = this.completedBindings;
			if (!completed.every((item, i) => sameData(item, bindings[i])))
				throw new Error('有部分绑定已保存，请核对后重试原操作或重置。');
			await this.bindingPlan(completed.map(item => ({ ...item, replace: true })));
			bindings = bindings.slice(completed.length);
		}
		const [config, before, { devices, plan }] = await Promise.all([
			uci.callLoad('device_access'), uci.changes(), bindings.length ? this.bindingPlan(bindings) : { plan: [] }
		]);
		if (!sameData(sessionPolicy(config), sessionPolicy(this.config)) || config.main.revision !== this.config.main.revision ||
			!sameData(config.draft, this.config.draft))
			throw new Error('联网控制配置已更新，请刷新页面后重试。');
		const update = !sameData(sessionPolicy(config), policy) || (needsApply(this.state) && !removeDraft);
		if (update || bindings.length) {
			checkReply(await validatePolicy(this.state.revision, policy, bindings));
		}
		this.setChanges(before);
		const previous = this.bindingChanges;
		const written = [];
		const rememberBindings = changes => {
			if (written.length) {
				const rows = (changes.dhcp || []).slice(before.dhcp?.length || 0).filter(row => written.includes(row[1]));
				if (rows.length)
					session.setLocalData('device-access-dhcp', {
						rows: [...(previous?.rows || []), ...rows],
						// Once saved, recheck the chosen addresses on apply even if the client has left.
						bindings: [...(previous?.bindings || []), ...bindings.slice(0, written.length).map(({ mac, ip, zone, name }) => ({ mac, ip, zone, name, replace: true }))]
					});
			}
		};
		try {
			if (update)
				await stagePolicy(config, policy, this.state.revision);
			// Reflect accepted writes in the fresh validation snapshot until the background refresh finishes.
			for (const { target, values } of plan) {
				if (target) {
					if (values.name) {
						await uci.callSet('dhcp', target, { name: values.name });
						devices.hosts.find(host => host['.name'] === target).name = values.name;
					}
					written.push(target);
				}
				else {
					const id = await uci.callAdd('dhcp', 'host', undefined, values);
					devices.hosts.push({ '.type': 'host', '.name': id, ...values });
					written.push(id);
				}
			}
			if (removeDraft)
				await uci.callDelete('device_access', 'draft');
			const [changes, savedConfig] = await Promise.all([
				uci.changes(), update || removeDraft ? uci.callLoad('device_access') : config
			]);
			rememberBindings(changes);
			this.setChanges(changes);
			this.config = savedConfig;
			this.completedBindings = null;
			if (devices)
				this.devices = devices;
		}
		catch (error) {
			// rpcd can accept an earlier write before a later call fails. Never
			// revert a shared package automatically or hide a partial save.
			const [changes, actual] = await Promise.all([uci.changes(), uci.callLoad('device_access')]);
			rememberBindings(changes);
			this.setChanges(changes);
			const policyChanged = !sameData(before.device_access, changes.device_access);
			const dhcpChanged = !sameData(before.dhcp, changes.dhcp);
			if (policyChanged || dhcpChanged) {
				const accepted = sameData(sessionPolicy(actual), policy) && sameData(actual.draft, config.draft) &&
					actual.main.revision === (update ? String(Number(this.state.revision) + 1) : config.main.revision);
				if (!accepted || (dhcpChanged && !written.length))
					throw new Error(`部分修改已暂存，请先核对 LuCI 更改列表并刷新页面。${error.message}`);
				this.config = actual;
				if (written.length)
					this.completedBindings = [...(this.completedBindings || []), ...bindings.slice(0, written.length)];
				const progress = bindings.length ? `DHCP 已完成 ${written.length}/${bindings.length} 项。` : '';
				const partial = new Error(`设备配置已暂存，${progress}可重试未完成的操作。${error.message}`);
				partial.policySaved = true;
				throw partial;
			}
			throw error;
		}
	},

	async migrateDraft(restore) {
		if (this.working || this.readonly || this.hasUnsavedEdits() || (this.hasPending && !(restore && this.retryImport)))
			return;
		const { draft } = this.state;
		if (!window.confirm(restore ? '将旧版草稿转入 LuCI 待应用列表？' : '将删除旧版草稿加入 LuCI 待应用列表？'))
			return;
		this.setWorking(true, '正在处理旧版草稿');
		try {
			await this.stage(restore ? draft.policy : this.editorPolicy(), restore ? draft.bindings : [], true);
			this.retryImport = false;
			this.resetEditor();
		}
		catch (error) {
			this.retryImport = restore && this.hasPending && sameData(sessionPolicy(this.config), draft.policy);
			ui.addNotification(null, E('p', [error.message]), 'danger');
		}
		finally {
			this.setWorking(false);
		}
	},

	async saveEdits(onSaveError) {
		if (this.working || this.readonly || !this.hasUnsavedEdits())
			return;
		this.setWorking(true, '正在保存到 LuCI');
		try {
			await this.stage(this.editorPolicy(), this.operations.filter(Boolean));
			this.resetEditor();
			this.showApprovalNotice('已保存，可在右上角查看 LuCI 待应用的更改。');
			return true;
		}
		catch (error) {
			if (onSaveError)
				onSaveError(error);
			else
				this.saveError = error.message || '请重试。';
		}
		finally {
			this.setWorking(false);
		}
	}
});
