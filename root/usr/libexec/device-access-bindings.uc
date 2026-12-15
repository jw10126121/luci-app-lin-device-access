// Read-only preflight against the router's current state. LuCI separately
// checks pending DHCP edits in its own rpcd session before staging writes.
import * as fs from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

function reject(message) {
	print(message);
	exit(1);
}

function ipv4(ip) {
	let parts = split(ip || '', '.');
	if (length(parts) != 4)
		return null;
	let n = 0;
	for (let part in parts) {
		if (!match(part, /^(0|[1-9][0-9]?[0-9]?)$/) || +part > 255)
			return null;
		n = n * 256 + int(part);
	}
	return n;
}

const bus = connect(null, 2);
const interfaces = bus?.call('network.interface', 'dump', {});
const nets = [];
for (let iface in interfaces?.interface) {
	let zone = iface.interface;
	if (!iface.up || (zone != 'lan' && zone != 'guest'))
		continue;
	for (let addr in iface['ipv4-address']) {
		let n = ipv4(addr.address);
		if (n == null || type(addr.mask) != 'int' || addr.mask < 1 || addr.mask > 32)
			continue;
		let size = 1 << (32 - addr.mask);
		let start = n - n % size;
		push(nets, { zone, address: addr.address, start, end: start + size - 1 });
	}
}
if (!length(nets))
	reject('无法读取主网或访客网段，请检查接口后刷新。');

function subnet(ip) {
	let n = ipv4(ip), found = null;
	if (n == null)
		return null;
	for (let net in nets) {
		if (n < net.start || n > net.end)
			continue;
		if (found && (found.zone != net.zone || found.start != net.start || found.end != net.end))
			return null;
		found = net;
	}
	return found;
}

function list(value) {
	return type(value) == 'array' ? value : [value];
}

function normalize(mac) {
	return replace(lc(mac || ''), /-/g, ':');
}

const hosts = [], occupied = {};
const uci = cursor();
const guestDHCP = uci.get_all('/etc/config/device_access')?.bindings?.guest === '1';
if (!uci.load('dhcp'))
	reject('无法读取 DHCP 静态绑定。');
uci.foreach('dhcp', 'host', host => {
	let macs = {};
	for (let value in list(host.mac))
		for (let mac in split(normalize(value), /\s+/))
			macs[mac] = true;
	push(hosts, { macs, ips: list(host.ip) });
});

function observe(ip, mac) {
	if (ipv4(ip) == null)
		return;
	if (!occupied[ip])
		occupied[ip] = {};
	occupied[ip][normalize(mac)] = true;
}

const leases = bus.call('luci-rpc', 'getDHCPLeases', {});
if (type(leases?.dhcp_leases) != 'array' && type(leases?.dhcp_leases4) != 'array')
	reject('无法检查 DHCP 租约，请刷新后重试。');
for (let group in [leases.dhcp_leases, leases.dhcp_leases4])
	for (let lease in group)
		if (lease.expires !== 0)
			observe(lease.ipaddr, lease.macaddr);

function check(mac, ip, rename, zone) {
	let net = subnet(ip), n = ipv4(ip);
	if (!net || (zone != 'auto' && net.zone != zone))
		reject('地址不在所选网段内或网段重叠，请刷新并更换。');
	if (net.zone == 'guest' && !guestDHCP)
		reject('访客网 DHCP 静态绑定已关闭，请在全局设置中开启。');
	if (n == net.start || n == net.end || length(filter(nets, item => item.address == ip)))
		reject('不能绑定路由器接口、网络地址或广播地址，请更换。');

	let owners = { [mac]: true }, matched = false;
	for (let host in hosts) {
		let sameMac = !!host.macs[mac];
		if (index(host.ips, ip) >= 0) {
			if (!rename || !sameMac || matched || host.pending)
				reject('此 IP 已用于 DHCP 静态绑定，请更换。');
			owners = host.macs;
			matched = true;
		}
		else if (sameMac) {
			for (let other in host.ips) {
				let previous = subnet(other);
				if (!previous || (previous.start <= net.end && net.start <= previous.end))
					reject('此 MAC 在同一网段已有绑定或原绑定网段未知，请核对后更换。');
			}
		}
	}
	if (rename && !matched)
		reject('原 DHCP 静态绑定已变化，请刷新后重试。');
	for (let owner in occupied[ip])
		if (!owners[owner])
			reject('此 IP 已被其他设备使用，请更换。');
	push(hosts, { macs: owners, ips: [ip], pending: true });
}

// Neighbor rows are space-separated. Validated binding fields use tabs.
for (let line in split(fs.stdin.read('all'), '\n')) {
	if (!line)
		continue;
	let fields = split(line, '\t');
	if (length(fields) == 1) {
		let neighbor = split(line, ' ');
		observe(neighbor[2], neighbor[0]);
	}
	else
		check(fields[0], fields[1], fields[2] == '1', fields[3]);
}
