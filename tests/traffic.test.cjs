const { test } = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, rmSync, existsSync, writeFileSync, readFileSync } = require('node:fs');
const { spawnSync } = require('node:child_process');

const { tmpdir } = require('node:os');
const { join } = require('node:path');
const source = readFileSync('root/usr/libexec/device-access-traffic.uc', 'utf8');
const available = spawnSync('ucode', ['-e', 'exit(0);']).status === 0;
const options = { skip: !available && 'requires OpenWrt ucode' };

// Run the actual timer and rule generator with a virtual clock and nft table.
function simulate(actions, failures = 0, renew = false) {
	// Keep the real declaration order. ucode does not hoist readCommand.
	const start = source.indexOf('function commandBudget');
	const program = `
		let now = 15, deadline = '12', present = true, layout = 'initial';
		let held = false, writes = 0, sleeps = [], reports = [], baseline;
		let failures = ${failures}, renew = ${renew};
		let runtime = 'test', devices = ['br-lan'], sampleDeadline, issue = 'read', output, batch;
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
			readfile: path => path == 'test.expires' ? deadline : path == 'test.rules' ? baseline : output,
			writefile: function(path, data) {
				if (path == 'test.rules') baseline = data;
				if (path == 'test.batch') batch = data;
				return length(data);
			},
			unlink: function(path) { if (path == 'test.expires') deadline = null; }
		};
		function runCommand(cmd, budget) {
			if (budget != 3000) die('bad timeout');
			if (index(cmd, '-f test.batch') < 0) {
				output = commandOutput(cmd);
				return 0;
			}
			writes++;
			if (failures-- > 0) return 1;
			present = index(batch, 'chain upload') >= 0;
			return 0;
		}
		${source.slice(start, source.indexOf('function clientInterface')).replaceAll('system(', 'runCommand(')}
		${source.slice(source.indexOf('function stop()'), source.indexOf('function extendDeadline()'))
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

// Exercise ucode's real system(), file I/O and flock without touching the router.
function fixture(t) {
	const cwd = mkdtempSync(join(tmpdir(), 'device-traffic-'));
	t.after(() => rmSync(cwd, { recursive: true, force: true }));
	const path = name => join(cwd, name);
	const run = program => {
		const result = spawnSync('ucode', ['-e', program], { cwd, encoding: 'utf8', timeout: 5000 });
		assert.equal(result.status, 0, result.stderr);
		return JSON.parse(result.stdout);
	};
	return { path, run };
}

test('a timed-out command leaves no output and expired budgets start no commands', options, t => {
	const { path, run } = fixture(t);
	const result = run(`
		import * as fs from 'fs';
		let runtime = 'test', sampleDeadline, issue, reasons = [];
		function uptime() { return 12; }
		${source.slice(source.indexOf('function commandBudget'), source.indexOf('function tablePresent'))}
		try { readCommand('exec sleep 2', 50); } catch (e) { push(reasons, issue); }
		sampleDeadline = 12.25;
		let budget = commandBudget(3000);
		sampleDeadline = 12;
		try { readCommand('exec touch unexpected'); } catch (e) { push(reasons, issue); }
		print({ budget, reasons });`);
	assert.deepEqual(result, { budget: 250, reasons: ['timeout', 'timeout'] });
	assert.equal(existsSync(path('test.output')), false);
	assert.equal(existsSync(path('unexpected')), false);
});

test('busy statistics lock returns after one second of retries and can be reacquired', options, t => {
	const { run } = fixture(t);
	const result = run(`
		import * as fs from 'fs';
		let runtime = 'test', waited = 0;
		function pause(ms) { waited += ms; }
		${source.slice(source.indexOf('function lock()'), source.indexOf('function remaining()')).replace('sleep(', 'pause(')}
		let holder = lock(), busy = lock() == null;
		holder.close();
		print({ busy, waited, acquired: !!lock() });`);
	assert.deepEqual(result, { busy: true, waited: 1000, acquired: true });
});

test('reload invalidates a fresh cache, preserves a concurrent reload and renews after slow work', options, t => {
	const { run, path } = fixture(t);
	writeFileSync(path('test.json'), '{"time": 15}');
	writeFileSync(path('test.expires'), '27');
	const result = run(`
		import * as fs from 'fs';
		let runtime = 'test', timeout = 12, cacheTTL = 0.75, now = 15, checks = 0, issue;
		function uptime() { return now; }
		function cursor() { return { get_all: () => ({ path: '/usr/libexec/device-access-traffic' }) }; }
		function configure() { checks++; if (checks == 1) fs.writefile('test.reload', '1'); }
		function sample() { now += 3; return { time: now }; }
		${source.slice(source.indexOf('function remaining()'), source.indexOf('function stop()'))}
		${source.slice(source.indexOf('function extendDeadline()'), source.indexOf('function renew()'))}
		function renew() { extendDeadline(); }
		${source.slice(source.indexOf('function request()'), source.indexOf('\ntry {\n\tlet action'))}
		let times = [request().time];
		fs.writefile('test.reload', '1');
		push(times, request().time, request().time, request().time);
		print({ checks, times, left: remaining() });`);
	assert.deepEqual(result, { checks: 2, times: [15, 18, 21, 21], left: 12 });
	assert.equal(existsSync(path('test.reload')), false);
});

test('download attribution accepts neighbor flags but excludes ambiguous, failed or non-client entries', options, t => {
	const { run } = fixture(t);
	const lines = [
		'192.168.1.12 dev br-lan lladdr 02:00:00:00:00:01 REACHABLE',
		'fd00::1 dev br-guest.5 lladdr 02:00:00:00:00:02 router STALE',
		'192.168.1.13 dev br-lan lladdr 02:00:00:00:00:03 PROBE',
		'192.168.1.13 dev br-lan lladdr 02:00:00:00:00:04 DELAY',
		'192.168.1.14 dev wan lladdr 02:00:00:00:00:01 REACHABLE',
		'192.168.1.15 dev br-lan lladdr 02:00:00:00:00:01 FAILED'
	];
	const result = run(`
		function clientDevices() { return ['br-lan', 'br-guest.*']; }
		function readCommand() { return ${JSON.stringify(lines.join('\n'))}; }
		${source.slice(source.indexOf('function clientInterface'), source.indexOf('function sample('))}
		print(neighbors());`);
	assert.deepEqual(result, { '192.168.1.12': '02:00:00:00:00:01', 'fd00::1': '02:00:00:00:00:02', '192.168.1.13': null });
});
