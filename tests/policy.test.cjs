// Run with node --test tests/*.test.cjs and OpenWrt's ucode (fs and uci modules).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, readFileSync, writeFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');

const mac = '02:00:00:00:00:01', other = '02:00:00:00:00:02';
const match = (op, right) => ({ match: { left: { payload: { protocol: 'ether', field: 'saddr' } }, op, right } });

function table() {
	const nftables = ['allowed', 'blocked', 'archived'].map(name => ({
		set: { name, type: 'ether_addr', elem: name === 'allowed' ? [other, mac] : [] }
	}));
	function chain(name, ...rules) {
		const chain = { name };
		if (['prerouting', 'forward'].includes(name))
			Object.assign(chain, { hook: name, type: 'filter', policy: 'accept', prio: name === 'forward' ? -1 : -300 });
		nftables.push({ chain }, ...rules.map(expr => ({ rule: { chain: name, expr } })));
	}
	for (const name of ['prerouting', 'forward', 'lan_prerouting', 'lan_forward', 'limited'])
		chain(name, [{ counter: {} }]);
	for (const name of ['guest_forward', 'guest_prerouting', 'lan_forward', 'lan_prerouting']) {
		const restrict = name === 'guest_forward' ? [{ counter: {} }, { drop: null }]
			: [{ goto: { target: name === 'guest_prerouting' ? 'limited' : name } }];
		chain(name + '_policy', [match('==', '@allowed'), match('!=', '@archived'), { return: null }],
			[match('==', '@blocked'), match('!=', '@archived'), ...restrict], restrict);
	}
	return { nftables };
}

const unavailable = spawnSync('ucode', ['-e', 'import "uci"; import "fs";']).status !== 0;
test('policy checks detect drift even when chains and sets still exist', { skip: unavailable && 'requires ucode, uci and fs' }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'deviceaccess'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const script = join(dir, 'policy.uc'), config = join(dir, 'device_access');
	writeFileSync(script, readFileSync('root/usr/libexec/device-access-policy.uc', 'utf8')
		.replace("'/etc/config/device_access'", JSON.stringify(config)));
	const policy = `config policy 'main'
	option enabled '1'
	option mode 'deny'
	option backend 'nft'
	list whitelist '${mac}'
	list whitelist '${other}'
`;
	writeFileSync(config, policy);
	function check(snapshot, expected) {
		const result = spawnSync('ucode', [script, 'check'], { input: JSON.stringify(snapshot), encoding: 'utf8' });
		assert.equal(result.stderr, '');
		assert.equal(result.status, expected ? 0 : 1);
	}
	check(table(), true);
	const modified = table();
	modified.nftables.find(item => item.chain?.name === 'forward').chain.prio = 0;
	check(modified, false);
	function snapshot(data) {
		const out = spawnSync('ucode', [script, 'snapshot'], { input: JSON.stringify(data), encoding: 'utf8' });
		assert.equal(out.status, 0, out.stderr);
		return out.stdout;
	}
	const live = table(), baseline = snapshot(live);
	assert.equal(snapshot(modified), 'drift');
	const expr = live.nftables.find(item => item.rule?.chain === 'limited').rule.expr;
	expr[0].counter = { packets: 15, bytes: 1234 };
	assert.equal(snapshot(live), baseline);
	expr.push({ drop: null });
	assert.notEqual(snapshot(live), baseline);
	// A single missing client and a completely empty allowlist both leave
	// all the named sets and policy chains in place.
	for (const [name, entries] of [['allowed', [other]], ['allowed', []], ['blocked', [mac]], ['archived', [mac]]]) {
		const snapshot = table();
		snapshot.nftables.find(item => item.set?.name === name).set.elem = entries;
		check(snapshot, false);
	}
	const stale = table();
	stale.nftables.find(item => item.rule?.chain === 'lan_forward_policy').rule.expr[0] = match('==', '@blocked');
	check(stale, false);
	writeFileSync(config, policy.replace("'deny'", "'allow'"));
	check(table(), false);
	writeFileSync(config, policy.replace(mac, 'invalid'));
	const invalid = spawnSync('ucode', [script], { encoding: 'utf8' });
	assert.notEqual(invalid.status, 0);
	assert.equal(invalid.stdout, '');
});

test('router checks the committed guest setting against the actual subnet', { skip: unavailable && 'requires ucode, uci and fs' }, t => {
	const dir = mkdtempSync(join(tmpdir(), 'devicebindings'));
	t.after(() => rmSync(dir, { recursive: true, force: true }));
	const script = join(dir, 'bindings.uc'), config = join(dir, 'device_access');
	const interfaces = ['lan', 'guest'].map((name, index) => ({
		interface: name, up: true, 'ipv4-address': [{ address: `192.168.${index}.1`, mask: 24 }]
	}));
	writeFileSync(script, readFileSync('root/usr/libexec/device-access-bindings.uc', 'utf8')
		.replace("import { connect } from 'ubus';", `function connect() {
			return { call: () => ({ interface: ${JSON.stringify(interfaces)}, dhcp_leases: [] }) };
		}`)
		.replace('cursor()', `cursor(${JSON.stringify(dir)})`)
		.replace("'/etc/config/device_access'", JSON.stringify(config)));
	writeFileSync(join(dir, 'dhcp'), "config dnsmasq\n");
	function check(zone, subnet, expected) {
		const input = `${mac}\t192.168.${subnet}.20\t0\t${zone}\tphone\n`;
		const result = spawnSync('ucode', [script], { input, encoding: 'utf8' });
		assert.equal(result.stderr, '');
		assert.equal(result.status, expected ? 1 : 0, result.stdout);
		if (expected) assert.match(result.stdout, expected);
	}
	for (const flag of ['', '0', '1']) {
		writeFileSync(config, "config policy 'main'\n" + (flag ? `config bindings 'bindings'\n option guest '${flag}'\n` : ''));
		check('lan', 0);
		check('lan', 1, /所选网段/);
		for (const zone of ['auto', 'guest']) check(zone, 1, flag === '1' ? null : /静态绑定已关闭/);
	}
});
