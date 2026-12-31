// Run the actual observer state machine without a router or a sleeping process.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { spawnSync } = require('node:child_process');

const source = readFileSync('root/usr/libexec/device-access-health.uc', 'utf8');
const available = spawnSync('ucode', ['-e', 'import "fs";']).status === 0;
const options = { skip: !available && 'requires ucode and fs' };
function events(...samples) {
	const script = source.slice(0, source.indexOf('while (true)')) + `
		cores = 4;
		for (let s in json(fs.stdin.read('all')))
			print(sprintf('%J', observe(s)), '\\n');`;
	const input = JSON.stringify(samples.map((s, i) => ({ now: i * 10, owners: {}, ...s })));
	const out = spawnSync('ucode', ['-e', script], { input, encoding: 'utf8' });
	assert.equal(out.stderr, '');
	assert.equal(out.status, 0);
	return out.stdout.trim().split('\n').map(line => JSON.parse(line));
}

test('missing counters, transient load and changing lock owners stay silent', options, () => {
	assert.deepEqual(events({}, { load: 8, owners: { 防火墙: '1' } },
		{ load: 7, owners: { 防火墙: '2' } }, { count: 89, max: 100, free: 51, total: 1000 }),
		[null, null, null, null]);
});

test('warn on sustained contention and late cleanup, report recovery once', options, () => {
	const busy = { load: 8, owners: { 网速统计: '101' }, expires: 10 };
	const out = events(busy, busy, busy, busy, {}, {}, {}, busy, busy, {}, {});
	assert.deepEqual(out.map(e => e?.[0] || null), [null, 'WARN', 'WARN', null, null, 'INFO', null, null, null, null, null]);
	assert.match(out[1][1], /持续高负载.*网速统计锁/);
	assert.match(out[2][1], /统计清理超时/);
	assert.doesNotMatch(out[1][1], /101/);
});

test('resource warnings work with speed off and rate-limit repeat episodes', options, () => {
	const low = { free: 0, total: 102400, max: 100, count: 90 };
	const out = events(low, low, { ...low, now: 1799 }, { ...low, now: 1800 });
	assert.deepEqual(out.map(e => e?.[0] || null), ['WARN', null, null, 'WARN']);
	assert.match(out[0][1], /可用内存≤5%.*连接跟踪≥90%.*0 MiB.*90\/100.*无统计期限/);
});

test('a second issue does not postpone the first reminder and can recover independently', options, () => {
	const low = { free: 1, total: 100 };
	const out = events(low, { ...low, now: 1790, count: 90, max: 100 }, { ...low, now: 1800 }, { ...low, now: 1810 });
	assert.match(out[1][1], /连接跟踪≥90%/);
	assert.match(out[2][1], /可用内存≤5%/);
	assert.match(out[3][1], /未再检测到连接跟踪≥90%/);
});
