// Run separately from rpcd and fw4. Never query nft, renew a sample or take
// a lock that an operation under observation may be waiting for.
import * as fs from 'fs';

const runtime = '/var/run/device-access-traffic';
const locks = {
	'网速统计': runtime + '.lock',
	'防火墙': '/var/run/fw4.lock',
	'联网配置': '/var/lock/devices_wan_access.lock'
};

function heldLocks() {
	let held = {};
	for (let line in split(fs.readfile('/proc/locks') || '', '\n')) {
		let m = match(line, /^\d+:\s+FLOCK\s+ADVISORY\s+WRITE\s+(\S+)\s+(\S+)/);
		if (m)
			held[m[2]] = m[1];
	}
	let owners = {};
	for (let name, path in locks) {
		let st = fs.stat(path);
		if (!st)
			continue;
		let id = sprintf('%02x:%02x:%d', st.dev.major, st.dev.minor, st.inode);
		if (held[id])
			owners[name] = held[id];
	}
	return owners;
}

function readNumber(path) {
	let value = trim(fs.readfile(path) || '');
	return match(value, /^\d+(\.\d+)?$/) ? +value : null;
}

function snapshot() {
	let mem = fs.readfile('/proc/meminfo') || '';
	let free = match(mem, /MemAvailable:\s+(\d+)/);
	let total = match(mem, /MemTotal:\s+(\d+)/);
	let ct = '/proc/sys/net/netfilter/nf_conntrack_';
	let load = match(fs.readfile('/proc/loadavg') || '', /^[0-9.]+/);
	return {
		now: int(split(fs.readfile('/proc/uptime'), ' ')[0]),
		free: free ? +free[1] : null, total: total ? +total[1] : null,
		load: load ? +load[0] : null,
		count: readNumber(ct + 'count'), max: readNumber(ct + 'max'),
		expires: readNumber(runtime + '.expires'), owners: heldLocks()
	};
}

function describe(s) {
	let deadline = s.expires == null ? '无统计期限' : s.expires > s.now ? '统计未到期' :
		sprintf('统计已过期 %d 秒', s.now - s.expires);
	return sprintf('开机 %d 秒，1 分钟负载 %s，可用内存 %s MiB，连接跟踪 %s/%s，%s。',
		s.now, s.load ?? '?', s.free == null ? '?' : int(s.free / 1024), s.count ?? '?', s.max ?? '?', deadline);
}

let cores = length(match(fs.readfile('/proc/stat') || '', /cpu[0-9]+ /g));
let previous, reported = {}, missing = {};
function observe(s) {
	let issues = [];
	if (s.free != null && s.total > 0 && s.free * 20 <= s.total)
		push(issues, '可用内存≤5%');
	if (s.count != null && s.max > 0 && s.count * 10 >= s.max * 9)
		push(issues, '连接跟踪≥90%');
	if (cores && s.load >= cores * 2 && previous?.load >= cores * 2)
		push(issues, '持续高负载');
	if (s.expires != null && s.now - s.expires >= 10)
		push(issues, '统计清理超时');
	for (let name, owner in s.owners) {
		if (previous?.owners[name] == owner)
			push(issues, name + '锁连续两次被同一进程占用');
	}
	previous = s;
	let warnings = [], recovered = [];
	for (let issue in issues) {
		if (missing[issue] != null)
			missing[issue] = 0;
		if (reported[issue] == null || s.now - reported[issue] >= 1800) {
			reported[issue] = s.now;
			missing[issue] = 0;
			push(warnings, issue);
		}
	}
	for (let issue in keys(missing)) {
		if (index(issues, issue) >= 0)
			continue;
		missing[issue]++;
		if (missing[issue] < 2)
			continue;
		delete missing[issue];
		push(recovered, issue);
	}
	if (length(warnings) || length(recovered)) {
		let message = length(warnings) ? join('、', warnings) + '。' : '';
		if (length(recovered))
			message += '连续两次未再检测到' + join('、', recovered) + '。';
		return [length(warnings) ? 'WARN' : 'INFO', message + describe(s)];
	}
}

while (true) {
	let current = snapshot();
	let event = observe(current);
	if (fs.writefile(runtime + '.health.tmp', current.now + ' ' + describe(current) + '\n'))
		fs.rename(runtime + '.health.tmp', runtime + '.health');
	if (event)
		system(['/usr/libexec/rpcd/device_access', 'health', event[0], event[1]]);
	sleep(10000);
}
