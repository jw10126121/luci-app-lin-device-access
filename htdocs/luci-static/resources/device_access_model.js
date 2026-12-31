'use strict';
'require baseclass';

function trafficRates(previous, current) {
	if (!previous || previous.generation !== current.generation || current.time <= previous.time)
		return null;
	const elapsed = current.time - previous.time;
	const rates = new Map();
	for (const [key, [mac, down, up]] of Object.entries(current.counters)) {
		if (!mac)
			continue;
		const before = previous.counters[key];
		if (before && (before[0] !== mac || down < before[1] || up < before[2]))
			continue;
		const rate = rates.get(mac) ?? { down: 0, up: 0 };
		rate.down += (down - (before?.[1] ?? 0)) / elapsed;
		rate.up += (up - (before?.[2] ?? 0)) / elapsed;
		rates.set(mac, rate);
	}
	return rates;
}

function permission(rule, mode) {
	if (rule === 'whitelist')
		return '允许联网（单设备规则）';
	if (rule === 'blacklist')
		return '禁止联网（单设备规则）';
	return mode === 'deny' ? '禁止联网（全局默认）' : '允许联网（全局默认）';
}

function uplinks(interfaces) {
	if (!interfaces?.interface)
		return '无法读取接口状态';
	const active = interfaces.interface.filter(iface => iface.up &&
		iface.route?.some(route => route.mask === 0 && ['0.0.0.0', '::'].includes(route.target)));
	return active.map(iface => iface.interface + (iface['dns-server']?.length ? '（有 DNS 配置）' : '（未上报 DNS）'))
		.join('、') || '未在已连接接口中发现默认路由';
}

return baseclass.extend({ trafficRates, permission, uplinks });
