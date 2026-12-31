const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { spawnSync } = require('node:child_process');

const source = readFileSync('root/usr/libexec/device-access-traffic.uc', 'utf8');
const available = spawnSync('ucode', ['-e', 'exit(0);']).status === 0;
const options = { skip: !available && 'requires OpenWrt ucode' };

// Run the actual timer and rule generator with a virtual clock and nft table.
function simulate(actions, failures = 0, renew = false) {
	// Keep the real declaration order. ucode does not hoist readCommand.
	const start = Math.min(source.indexOf('function readCommand'), source.indexOf('function tablePresent'));
	const program = `
		let now = 15, deadline = '12', present = true, layout = 'initial';
		let held = false, writes = 0, sleeps = [], reports = [], baseline;
		let failures = ${failures}, renew = ${renew};
		let runtime = 'test', devices = ['br-lan'];
		function uptime() { return now; }
		function clientDevices() { return devices; }
		function lock() {
			if (held) die('double lock');
			held = true;
			return { close: function() { held = false; } };
		}
		function pause(ms) {
			if (held || length(sleeps) > 6) die('bad retry');
			push(sleeps, ms);
			now += ms / 1000;
			if (renew && length(sleeps) == 1) deadline = '29';
		}
		function logReport(report) {
			if (held) die('logging under lock');
			push(reports, report[2]);
		}
		function commandOutput(cmd) {
			if (index(cmd, 'list tables') >= 0)
				return present ? 'table inet device_access_traffic' : '';
			return layout;
		}
		let fs = {
			open: () => ({ lock: () => true, close: () => true }),
			readfile: path => path == 'test.expires' ? deadline : path == 'test.rules' ? baseline : null,
			writefile: function(path, data) { if (path == 'test.rules') baseline = data; return true; },
			unlink: function(path) { if (path == 'test.expires') deadline = null; },
			popen: function(cmd, mode) {
				if (mode != 'w')
					return { read: () => commandOutput(cmd), close: () => 0 };
				writes++;
				let installing;
				return {
					write: function(rules) { installing = index(rules, 'chain upload') >= 0; },
					close: function() {
						if (failures-- > 0) return 1;
						present = installing;
						return 0;
					}
				};
			}
		};
		${source.slice(start, source.indexOf('function clientInterface'))}
		${source.slice(source.indexOf('function stop()'), source.indexOf('function renew()'))
			.replaceAll('sleep(', 'pause(').replace('system(report)', 'logReport(report)')}
		let failed = false;
		try { ${actions} }
		catch (e) {
			if (index(e.message, '无法更新实时网速统计规则') < 0) die(e.message);
			failed = true;
		}
		print({ writes, sleeps, reports, failed, present, held });`;
	const result = spawnSync('ucode', ['-e', program], { encoding: 'utf8', timeout: 5000 });
	assert.equal(result.status, 0, result.stderr);
	return JSON.parse(result.stdout);
}

test('idle cleanup retries with a bounded delay, releasing the lock before sleeping', options, () => {
	assert.deepEqual(simulate('watch();', 2), {
		writes: 3, sleeps: [2000, 5000], reports: ['INFO'], failed: false, present: false, held: false
	});
	assert.deepEqual(simulate('watch();', 5), {
		writes: 5, sleeps: [2000, 5000, 15000, 30000], reports: ['WARN'], failed: true, present: true, held: false
	});
});

test('a new sample during retry postpones cleanup until the renewed deadline', options, () => {
	const result = simulate('watch();', 1, true);
	assert.deepEqual(result.sleeps, [2000, 12001]);
	assert.equal(result.writes, 2);
	assert.equal(result.present, false);
});

test('unchanged accounting rules survive reload and absent tables need no cleanup', options, () => {
	assert.equal(simulate('present = false; stop();').writes, 0);
	const reload = 'configure(true); configure(true);';
	assert.equal(simulate(reload).writes, 1);
	assert.equal(simulate(reload + 'devices = ["br-other"]; configure(true);').writes, 2);
	assert.equal(simulate(reload + 'layout = "changed"; configure(true);').writes, 2);
});
