// Keep the accounting table independent of policy edits and proxy rules.
import * as fs from 'fs';
import { cursor } from 'uci';

const runtime = '/var/run/device-access-traffic';
const timeout = 12;
const cacheTTL = 0.75; // Below the fastest selectable interval (1 second).
let sampleDeadline, issue = 'read';

function uptime() {
	return +split(fs.readfile('/proc/uptime'), ' ')[0];
}

function clientDevices() {
	let devices = [];
	let state = json(fs.readfile('/var/run/fw4.state'));
	for (let zone in state.zones) {
		if (zone.name != 'lan' && zone.name != 'guest')
			continue;
		for (let dev in zone.match_devices) {
			if (!match(dev, /^[a-zA-Z0-9_.:@+-]+\*?$/))
				die('无效的客户端接口');
			push(devices, dev);
		}
	}
	if (!length(devices))
		die('未找到 LAN 或访客接口');
	return devices;
}

// ucode's system() kills the direct child on timeout. Use exec so the child
// is nft/ip itself. All callers hold the statistics lock, including the switch.
function commandBudget(limit) {
	if (sampleDeadline == null)
		return limit;
	let left = int((sampleDeadline - uptime()) * 1000);
	if (left <= 0) {
		issue = 'timeout';
		die('网速采样超时');
	}
	return left < limit ? left : limit;
}

function readCommand(cmd, limit) {
	let path = runtime + '.output';
	let status = system(cmd + ' >' + path, commandBudget(limit ?? 3000));
	let data = status === 0 ? fs.readfile(path) : null;
	fs.unlink(path);
	if (status == -9)
		issue = 'timeout';
	if (data == null)
		die('无法读取网速统计数据');
	return data;
}

function tablePresent() {
	return index(split(readCommand('exec nft list tables inet'), '\n'), 'table inet device_access_traffic') >= 0;
}

// Terse, stateless output excludes dynamic set members and their counters.
function tableLayout(rules) {
	return rules + readCommand('exec nft -n -s -t list table inet device_access_traffic');
}

function configure(enable, check) {
	issue = 'rules';
	let rules = 'add table inet device_access_traffic\ndelete table inet device_access_traffic\n';
	if (enable) {
		let ingress = '', egress = '', local = '', forwarded = '';
		for (let dev in clientDevices()) {
			ingress += `iifname "${dev}" goto upload\n`;
			forwarded += `iifname "${dev}" return\n`;
			egress += `oifname "${dev}" goto download\n`;
			local += `fib daddr oifname "${dev}" return\n`;
		}
		// Count after device_access's raw hook but before TPROXY/redirect.
		// On the return path wait for reverse NAT to restore the remote IP.
		rules += `table inet device_access_traffic {
			set tx { type ether_addr; flags dynamic,timeout; timeout 5m; size 4096; }
			set rx4 { type ipv4_addr; flags dynamic,timeout; timeout 5m; size 4096; }
			set rx6 { type ipv6_addr; flags dynamic,timeout; timeout 5m; size 8192; }
			chain upload {
				fib daddr type { local, broadcast, multicast } return
				${local}
				update @tx { ether saddr counter }
			}
			chain download {
				fib saddr type local return
				ip daddr { 224.0.0.0/4, 255.255.255.255 } return
				ip6 daddr ff00::/8 return
				update @rx4 { ip daddr counter }
				update @rx6 { ip6 daddr counter }
			}
			chain pre {
				type filter hook prerouting priority raw + 1; policy accept;
				${ingress}
			}
			chain post {
				type filter hook postrouting priority srcnat + 1; policy accept;
				${forwarded}
				${egress}
			}
		}\n`;
	}
	let path = runtime + '.rules';
	if (!check) {
		let present = tablePresent();
		if (!enable && !present) {
			fs.unlink(path);
			return;
		}
		if (enable && present && fs.readfile(path) === tableLayout(rules))
			return;
	}
	let batch = runtime + '.batch', budget = commandBudget(3000);
	let status = fs.writefile(batch, rules) == length(rules)
		? system((check ? 'exec nft -c -f ' : 'exec nft -f ') + batch, budget) : null;
	fs.unlink(batch);
	if (status !== 0) {
		issue = status == -9 ? 'timeout' : 'rules';
		die('无法更新实时网速统计规则');
	}
	if (check)
		return;
	if (enable)
		fs.writefile(path, tableLayout(rules));
	else
		fs.unlink(path);
}

function clientInterface(devices, name) {
	for (let dev in devices) {
		if (substr(dev, -1) == '*' ? index(name, substr(dev, 0, -1)) == 0 : dev == name)
			return true;
	}
	return false;
}

function neighbors() {
	let devices = clientDevices();
	let addresses = {};
	for (let line in split(readCommand('exec ip neigh show', 2000), '\n')) {
		let entry = match(trim(line), /^([^ ]+) dev ([^ ]+) lladdr ([0-9a-f:]{17}) (.* )?(REACHABLE|STALE|DELAY|PROBE|PERMANENT|NOARP)$/i);
		if (!entry || !clientInterface(devices, entry[2]))
			continue;
		let ip = entry[1], mac = lc(entry[3]);
		// Ambiguous or unresolved IPs still need a baseline, never charge
		// their previous bytes to a newly discovered owner.
		addresses[ip] = (exists(addresses, ip) && addresses[ip] != mac) ? null : mac;
	}
	return addresses;
}

function sample(previous) {
	let snapshot = json(readCommand('exec nft -j list table inet device_access_traffic'));
	let time = uptime();
	let addresses = neighbors(), counters = {}, handle, sets = 0;
	for (let item in snapshot.nftables) {
		if (item.table)
			handle = item.table.handle;
		let set = item.set;
		if (!set || index(['tx', 'rx4', 'rx6'], set.name) < 0)
			continue;
		sets++;
		for (let element in set.elem) {
			let key = element.elem.val, bytes = element.elem.counter.bytes;
			if (!key || bytes == null)
				die('当前 nftables 无法读取独立计数器');
			counters[key] = set.name == 'tx' ? [lc(key), 0, bytes] : [addresses[key], bytes, 0];
		}
	}
	if (sets != 3 || handle == null) {
		issue = 'rules';
		die('统计规则不完整，请重新开启实时网速');
	}
	let result = { ok: true, time, generation: trim(fs.readfile('/proc/sys/kernel/random/boot_id')) + ':' + handle, counters };
	if (previous && previous.generation == result.generation && time - previous.checked < 10) {
		result.checked = previous.checked;
		if (previous.warning)
			result.warning = previous.warning;
	}
	else {
		result.checked = time;
		if (system('exec nft list flowtable inet fw4 ft >/dev/null 2>&1', commandBudget(1000)) == 0)
			result.warning = '检测到流量分载，部分流量可能未计入网速。';
	}
	return result;
}

// Serialize cache misses, expiry and the switch's UCI commit.
// Close on exec so the timer never inherits the request's lock.
function lock() {
	let file = fs.open(runtime + '.lock', 'we');
	if (!file)
		die('无法锁定网速统计');
	for (let i = 0; i <= 20; i++) {
		if (file.lock('xn'))
			return file;
		if (i < 20)
			sleep(50);
	}
	file.close();
	return null;
}

function remaining() {
	return +(fs.readfile(runtime + '.expires') || 0) - uptime();
}

function stop() {
	configure(false);
	fs.unlink(runtime + '.expires');
	fs.unlink(runtime + '.json');
	fs.unlink(runtime + '.reload');
}

// Record completed idle cleanups, never individual requests. Reserve the
// timestamp under the statistics lock, then log only after releasing it.
function idleReport(failed) {
	let path = runtime + (failed ? '.cleanup-error' : '.cleanup');
	let now = uptime(), last = fs.readfile(path);
	if (last && now - +last < (failed ? 300 : 1800))
		return;
	if (fs.writefile(path, '' + now))
		return ['/usr/libexec/rpcd/device_access', 'health', failed ? 'WARN' : 'INFO',
			failed ? '实时网速到期，清理临时统计规则失败。' : '实时网速请求已停止，已到期清理临时统计规则。'];
}

// One sleeping timer per router. It rechecks the deadline under the same
// lock as the readers, so an older timeout cannot remove a new session.
function watch() {
	let owner = fs.open(runtime + '.timer', 'we');
	if (!owner.lock('xn'))
		return;
	let retries = [2, 5, 15, 30], attempt = 0, deadline;
	while (true) {
		let guard = lock();
		if (!guard) {
			// A sampler may have renewed while seeing this timer as its owner.
			// Keep the single timer alive until we can recheck under the lock.
			sleep(2000);
			continue;
		}
		let expires = fs.readfile(runtime + '.expires');
		if (expires !== deadline) {
			deadline = expires;
			attempt = 0;
		}
		let delay = +expires - uptime();
		if (delay <= 0) {
			let failure, report;
			if (expires != null) {
				try { stop(); } catch (e) { failure = e; }
				if (failure && attempt < length(retries)) {
					guard.close();
					sleep(retries[attempt++] * 1000);
					continue;
				}
				report = idleReport(!!failure);
				if (report && attempt)
					report[3] = failure ? '实时网速到期，重试后仍无法清理临时统计规则。' : '实时网速到期，重试后已清理临时统计规则。';
			}
			owner.close();
			guard.close();
			if (report)
				system(report);
			if (failure)
				die(failure.message);
			return;
		}
		guard.close();
		sleep(int(delay * 1000) + 1);
	}
}

function extendDeadline() {
	if (!fs.writefile(runtime + '.expires', '' + (uptime() + timeout)))
		die('无法更新网速计时器');
}

function renew() {
	let owner = fs.open(runtime + '.timer', 'we');
	if (owner.lock('xn')) {
		owner.close();
		if (system('ucode /usr/libexec/device-access-traffic.uc watch </dev/null >/dev/null 2>&1 &') != 0)
			die('无法启动网速计时器');
	}
	extendDeadline();
}

// rpcd rate-limits each class under its own nonblocking log lock.
function diagnostic(start, acquired, failure) {
	let now = uptime();
	if (!failure && now - start < 2)
		return;
	return sprintf('exec /usr/libexec/rpcd/device_access traffic_issue %s %d %d %d',
		failure ? issue : 'slow', int((now - start) * 1000), remaining() > 0 ? 1 : 0, int((acquired - start) * 1000));
}

function request() {
	let uci = cursor();
	let config = uci.get_all('firewall', 'device_access_traffic');
	if (config?.path != '/usr/libexec/device-access-traffic' || config.enabled == '0')
		return { ok: true, enabled: false };

	// Consume before checking the layout. A concurrent reload leaves a new
	// marker for the next poll, even if this one has already read fw4.state.
	let recheck = fs.unlink(runtime + '.reload');
	let active = remaining() > 0 && !recheck;
	let previous = null;
	if (active) {
		let cached = fs.readfile(runtime + '.json');
		if (cached) {
			try { previous = json(cached); } catch (e) { /* Rebuild a partial cache. */ }
		}
	}
	renew();
	if (previous && uptime() - previous.time < cacheTTL)
		return previous;
	if (!active)
		configure(true);
	issue = 'read';
	let result = sample(previous);
	fs.writefile(runtime + '.json', sprintf('%J', result));
	// Browsers wait up to ten seconds *after* receiving a sample.
	if (remaining() < timeout - 0.5)
		extendDeadline();
	return result;
}

try {
	let action = ARGV[0];
	if (action == 'watch')
		watch();
	else if (action == 'sample') {
		let start = uptime();
		sampleDeadline = start + 5;
		let guard = lock();
		let acquired = uptime();
		if (!guard) {
			issue = 'lock';
			system(diagnostic(start, acquired, true), 500);
			die('网速统计锁等待超时');
		}
		let result, failure;
		try { result = request(); }
		catch (e) { failure = e; }
		let report = diagnostic(start, acquired, !!failure);
		if (failure) {
			// Do not run more nft commands after exhausting the sample budget.
			fs.unlink(runtime + '.json');
			fs.writefile(runtime + '.reload', '1');
		}
		guard.close();
		if (report)
			system(report, 500);
		if (failure)
			die(failure.message);
		delete result.checked;
		result.elapsed_ms = int((uptime() - start) * 1000);
		result.lock_ms = int((acquired - start) * 1000);
		print(result, '\n');
	}
	// The switch holds the lock until its UCI commit is complete.
	else if (action == 'check')
		configure(true, true);
	else if (action == 'stop')
		stop();
	else
		exit(1);
}
catch (err) {
	if (ARGV[0] == 'sample')
		print({ ok: false, error: issue == 'lock' ? '网速统计正忙，请稍后重试。' :
			issue == 'timeout' ? '网速采样超时，请稍后重试。' : '无法读取实时网速，请检查防火墙或重新开启统计。' }, '\n');
	else {
		warn(err.message, '\n');
		exit(1);
	}
}
