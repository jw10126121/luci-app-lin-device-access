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

function identifyGuests(data) {
	let state = fs.readfile('/var/run/fw4.state');
	if (!state)
		return {};
	let zones;
	try {
		zones = json(state).zones;
	}
	catch (e) { return {}; }

	let resolved = {}, guests = {};
	for (let interfaces in [data.neighbor_interfaces, data.wireless_interfaces]) {
		for (let mac, ports in interfaces) {
			for (let port in split(ports, ' ')) {
				if (!(port in resolved))
					resolved[port] = portZone(port, zones);
				if (resolved[port] == 'lan') {
					delete guests[mac];
					break;
				}
				if (resolved[port] == 'guest')
					guests[mac] = true;
			}
		}
	}
	return guests;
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

	let changed = false;
	for (let mac, link in data.connections) {
		let last = history[mac];
		// A lingering bridge entry may fill a gap, but cannot supersede
		// a confirmed connection while the device is offline.
		if (last && !data.online[mac])
			continue;
		let ssid = link == 'wireless' ? (data.ssids[mac] || '') : '';
		let guest = !!data.guests[mac];
		if (last?.link == link && last.ssid == ssid && !!last.guest == guest)
			continue;
		delete history[mac];
		history[mac] = { link, ssid, guest };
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
	for (let mac, last in history) {
		if (data.online[mac])
			continue;
		data.last_connections[mac] = last.link;
		if (last.ssid)
			data.last_ssids[mac] = last.ssid;
		if (last.guest)
			data.guests[mac] = true;
	}
}

let data = json(fs.stdin.read('all'));
data.guests = identifyGuests(data);
delete data.neighbor_interfaces;
delete data.wireless_interfaces;
remember(data);
print(data, '\n');
