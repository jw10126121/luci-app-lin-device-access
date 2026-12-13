// Share observations across LuCI sessions without writing to the flash overlay.
import * as fs from 'fs';

const path = '/var/run/device-access-connections.json';
const limit = 512;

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
		if (last?.link == link && last.ssid == ssid)
			continue;
		delete history[mac];
		history[mac] = { link, ssid };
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
	}
}

let data = json(fs.stdin.read('all'));
remember(data);
print(data, '\n');
