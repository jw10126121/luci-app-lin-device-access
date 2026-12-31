// Share observations across LuCI sessions without writing to the flash overlay.
import * as fs from 'fs';

const path = '/var/run/device-access-connections.json';
const limit = 512;

function portZone(port, zones) {
	let master = fs.readlink(`/sys/class/net/${port}/master`);
	let device = master ? fs.basename(master) : port;
	for (let zone in zones) {
		if (zone.name != 'lan' && zone.name != 'guest')
			continue;
		for (let pattern in zone.match_devices)
			if (wildcard(device, pattern))
				return zone.name;
	}
	return '';
}

function identifyZones(data) {
	let state = fs.readfile('/var/run/fw4.state');
	if (!state)
		return {};
	let zones;
	try {
		zones = json(state).zones;
	}
	catch (e) { return {}; }

	let resolved = {}, networks = {};
	// A wireless association supersedes neighbors left on the previous bridge.
	for (let interfaces in [data.neighbor_interfaces, data.wireless_interfaces]) {
		for (let mac, ports in interfaces) {
			let network = null;
			for (let port in split(ports, ' ')) {
				if (!(port in resolved))
					resolved[port] = portZone(port, zones);
				if (!resolved[port])
					continue;
				if (network && network != resolved[port]) {
					network = '';
					break;
				}
				network = resolved[port];
			}
			if (network != null)
				networks[mac] = network;
		}
	}
	return networks;
}

function remember(data) {
	let guard = fs.open(path + '.lock', 'w');
	if (!guard || !guard.lock('x'))
		return;

	let history = {}, cached = fs.readfile(path);
	if (cached) {
		try {
			let saved = json(cached);
			if (type(saved) == 'object')
				history = saved;
		}
		catch (e) { /* Rebuild a damaged cache from current observations. */ }
	}

	// Only a single reachable IPv4 address is unambiguous for this MAC.
	let ipv4 = {};
	for (let ip, mac in data.addresses) {
		if (index(ip, ':') == -1)
			ipv4[mac] = mac in ipv4 ? null : ip;
	}

	let changed = false;
	let now = int(split(fs.readfile('/proc/uptime'), ' ')[0]);
	for (let mac in keys({ ...ipv4, ...data.connections })) {
		let link = data.connections[mac];
		let last = history[mac];
		// A lingering bridge entry may fill a gap, but cannot supersede
		// a confirmed connection while the device is offline.
		if (last && !data.online[mac])
			continue;
		let ssid = link == 'wireless' ? (data.ssids[mac] || '') : '';
		let zone = data.zones[mac];
		let seen = data.online[mac] ? now : last?.seen;
		if (last?.seen != null && now - last.seen < 60)
			seen = last.seen;
		let ip = ipv4[mac] || (last?.zone == zone ? last?.ip : null);
		if (last && last.link == link && last.ssid == ssid && last.zone == zone && last.ip == ip && last.seen == seen)
			continue;
		delete history[mac];
		history[mac] = { link, ssid, zone, ip, seen };
		changed = true;
	}
	if (changed) {
		let macs = keys(history);
		for (let i = 0; i < length(macs) - limit; i++)
			delete history[macs[i]];
		let contents = sprintf('%J', history);
		if (fs.writefile(path + '.tmp', contents) != length(contents) || !fs.rename(path + '.tmp', path))
			fs.unlink(path + '.tmp');
	}
	guard.close();

	// History must never create rows, imply presence or influence traffic.
	data.last_connections = {};
	data.last_ssids = {};
	data.last_ips = {};
	data.last_seen = {};
	for (let mac, last in history) {
		if (last.ip)
			data.last_ips[mac] = last.ip;
		if (data.online[mac])
			continue;
		if (last.seen != null)
			data.last_seen[mac] = int((now - last.seen) / 60);
		if (last.link)
			data.last_connections[mac] = last.link;
		if (last.ssid)
			data.last_ssids[mac] = last.ssid;
		if (last.zone || last.guest)
			data.zones[mac] = last.zone || 'guest';
	}
}

let data = json(fs.stdin.read('all'));
data.zones = identifyZones(data);
delete data.neighbor_interfaces;
delete data.wireless_interfaces;
remember(data);
data.guests = {};
for (let mac, zone in data.zones)
	if (zone == 'guest')
		data.guests[mac] = true;
print(data, '\n');
