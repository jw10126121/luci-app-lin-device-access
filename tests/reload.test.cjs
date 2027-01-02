const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { spawnSync } = require('node:child_process');

// Exercise the RPC's reload decisions and the nft batch generator in a private
// directory. Stub OpenWrt services, the committed snapshot and the live check.
const rpc = readFileSync('root/usr/libexec/rpcd/device_access', 'utf8');
const firewall = readFileSync('root/usr/libexec/device-access-firewall', 'utf8');
const functions = rpc.slice(rpc.indexOf('job_dir='), rpc.indexOf('\ncase "$1" in\n'))
	.replaceAll('/var/lock/devices_wan_access.lock', 'policy.lock')
	.replaceAll('/var/run/fw4.lock', 'fw4.lock')
	.replaceAll('/etc/init.d/firewall reload', 'reload_fw4');
const helper = firewall.slice(firewall.indexOf('match_ingress()'))
	.replace('/var/run/device-access.rules', './baseline')
	.replace('/tmp/device-access-rules.', './batch.');

const script = `
${functions}
approval_firewall=run_include
flock() {
	if [ "$locks" = real ]; then
		if command -v /usr/bin/flock >/dev/null; then
			/usr/bin/flock "$@"
		else
			# macOS has flock(2) but no standalone flock utility.
			/usr/bin/python3 -c 'import fcntl, sys; fcntl.flock(int(sys.argv[1]), fcntl.LOCK_EX)' "$2"
		fi
	fi
}
log_context() { echo synced >> events; }
log_event() { echo log >> events; }
access_log() { :; }
fail() { echo "$*" >&2; exit 1; }
prepare_change() { :; }
abort_change() { fail "$@"; }
fw4() { [ "$1" = check ]; }
reload_fw4() {
	echo reload >> events
	if [ "$enabled" = 1 ]; then run_include; fi
}
get() {
	case "$1" in
		*device_access.main.enabled) echo "$control" ;;
		device_access.main.revision) echo 12 ;;
		device_access.main.mode) echo allow ;;
		device_access.main.backend) echo nft ;;
		firewall.device_access_nft) [ "$include" = 1 ] && echo include ;;
		firewall.device_access_nft.path) [ "$include" = 1 ] && echo "$approval_firewall" ;;
		*) return 1 ;;
	esac
}
uci() {
	case "$1" in
		changes) echo "$pending" ;;
		-q) return 0 ;;
		set|delete|commit) echo "$*" >> events ;;
		*) return 1 ;;
	esac
}
ucode() {
	if [ "$2" = snapshot ]; then cat; else echo snapshot; fi
}
json_load() { [ "$1" = snapshot ] || [ "$1" = settings ]; }
json_get_vars() {
	case "$1" in
		days) days=3 kib=32 ;;
		connections_interval) connections_interval=$interval logs_interval=10 ;;
	esac
}
json_get_type() { [ "$client" = current ]; }
json_is_a() { :; }
json_init() { :; }
json_add_boolean() { :; }
json_add_int() { :; }
json_add_object() { :; }
json_close_object() { :; }
json_dump() { echo reply >> events; }
json_get_var() {
	case "$1" in
		enabled) enabled=$control ;;
		guest_dhcp) guest_dhcp=$guest_setting ;;
		policy_mode) policy_mode=$mode ;;
	esac
}
json_load_file() { :; }
web_rules() { echo "tcp dport $port return"; }
zone_devices() { lan_devices=$lan; guest_devices=$guest; }
nft() {
	case "$1 $2" in
		'list flowtable')
			if [ ! -f offload ]; then echo 'No such file or directory' >&2; return 1; fi ;;
		'-a list') echo 'meta l4proto { tcp, udp } flow add @ft # handle 12' ;;
		'list set') return 1 ;;
		'list tables')
			echo check >> events
			[ ! -f unreadable ] || return 1
			if [ -f active ]; then echo 'table inet device_access'; fi ;;
		'-j list') cat active ;;
		'list chain') return 0 ;;
		'list table') [ -f active ] ;;
		'-c -f') echo preflight >> events ;;
		'-f '*)
			echo write >> events
			cat "$2" >> batches
			case "$outcome" in
				error) return 1 ;;
				unchanged) return 0 ;;
			esac
			rm -f offload
			if [ "$control" = 1 ]; then echo verified > active; else rm -f active; fi ;;
		*) echo "Unexpected nft command: $*" >&2; return 1 ;;
	esac
}
run_include() (
	${helper}
)
mode=allow port=80 lan=br-lan
if [ "$initial" = 1 ]; then
	if [ "$control" = 1 ]; then run_include || exit 1; else touch active; fi
fi
: >events
: >batches
for action in "$@"; do
	case "$action" in
		status) policy status ;;
		repair) expected_revision=12; repair_policy ;;
		stale) expected_revision=11; repair_policy ;;
		report) policy status; echo "$rule_status" >>events ;;
		forget) rm -f baseline ;;
		preflight) sync_approval preflight ;;
		upgrade) upgrade_policy ;;
		reload) reload_policy ;;
		fw4) run_include ;;
		settings) echo settings | save_log_settings ;;
		parallel)
			(reload_policy) & first=$!
			(reload_policy) & second=$!
			(exec 8>fw4.lock; flock -x 8 && run_include) & third=$!
			wait "$first" && wait "$second" && wait "$third" ;;
		deny) mode=deny ;;
		rollback) mode=allow ;;
		port) port=8080 ;;
		lan) lan=br-new ;;
		guest) guest=br-guest ;;
		drift) echo modified >active ;;
		offload|unreadable) touch "$action" ;;
	esac || exit 1
done
`;

function simulate(t, actions, options = {}, expectedError) {
	const cwd = mkdtempSync(join(tmpdir(), 'device-reload-'));
	t.after(() => rmSync(cwd, { recursive: true, force: true }));
	const result = spawnSync('/bin/sh', ['-c', script, 'test', ...actions], {
		cwd, encoding: 'utf8', timeout: 30000,
		env: { PATH: '/usr/bin:/bin', control: 1, initial: 1, include: 1, ...options }
	});
	assert.equal(result.status, expectedError ? 1 : 0, result.stderr);
	if (expectedError) assert.match(result.stderr, expectedError);
	const events = readFileSync(join(cwd, 'events'), 'utf8').split('\n').filter(Boolean);
	const batches = readFileSync(join(cwd, 'batches'), 'utf8');
	const writes = events.filter(event => event === 'write').length;
	t.diagnostic(`Policy writes: ${writes}, checks: ${events.filter(event => event === 'check').length}`);
	return { events, batches, writes };
}

test('duplicate global settings from both old and current clients are read-only', t => {
	for (const client of ['old', 'current']) {
		const { events } = simulate(t, ['settings'], { client, interval: 30, guest_setting: 0 });
		assert.deepEqual(events, ['reply']);
	}
});

test('changed settings share one commit and log entry and skip unchanged retention', t => {
	const { events } = simulate(t, ['settings'], { client: 'current', interval: 15, guest_setting: 1 });
	assert.deepEqual(events, ['set device_access.refresh=refresh_settings',
		'set device_access.refresh.connections_interval=15', 'set device_access.refresh.logs_interval=10',
		'set device_access.bindings=bindings', 'set device_access.bindings.guest=1',
		'commit device_access', 'log', 'reply']);
});

test('status, preflight and a matching upgrade leave running rules alone', t => {
	const { events, batches } = simulate(t, ['status', 'preflight', 'upgrade']);
	assert.deepEqual(events, ['check', 'preflight', 'check']);
	assert.equal(batches, '');
});

test('100 matching reloads check live state without any writes, reloads or sync logs', t => {
	const { events, batches } = simulate(t, Array(100).fill('reload'));
	assert.deepEqual(events, Array(100).fill('check'));
	assert.equal(batches, '');
});

test('interface, port, offload and external changes each require exactly one repair', t => {
	for (const change of ['lan', 'guest', 'port', 'offload', 'drift']) {
		const { writes, batches } = simulate(t, [change, 'reload', 'reload']);
		assert.equal(writes, 1, change);
		if (change === 'offload') assert.match(batches, /delete flowtable inet fw4 ft/);
	}
});

test('simultaneous service and fw4 reloads share a single repair under the firewall lock', t => {
	const { writes } = simulate(t, ['parallel'], { initial: 0, locks: 'real' });
	assert.equal(writes, 1);
});

test('a policy change and rollback each update once across fw4 reloads', t => {
	const { writes, events } = simulate(t, ['deny', 'fw4', 'reload', 'rollback', 'reload', 'fw4']);
	assert.equal(writes, 2);
	assert.equal(events.filter(event => event === 'synced').length, 1);
});

test('a failed table query cannot be treated as absence', t => {
	const { writes } = simulate(t, ['unreadable', 'reload'], { control: 0, include: 0 }, /无法同步/);
	assert.equal(writes, 0);
});

test('missing runtime rules are restored without rewriting firewall config', t => {
	const { events, batches } = simulate(t, ['reload'], { initial: 0 });
	assert.deepEqual(events, ['check', 'write', 'check', 'synced']);
	assert.match(batches, /add set inet device_access allowed/);
});

test('fw4 can re-create a missing policy without a service reload', t => {
	const { events, batches } = simulate(t, ['fw4'], { initial: 0 });
	assert.deepEqual(events, ['check', 'write', 'check']);
	assert.match(batches, /iifname "br-lan" goto lan_forward_policy/);
});

test('installing the include loads policy through fw4 and verifies it', t => {
	const { events, batches, writes } = simulate(t, ['reload'], { initial: 0, include: 0 });
	assert.ok(events.includes('commit firewall'));
	assert.ok(events.includes('reload'));
	assert.equal(writes, 1);
	assert.match(batches, /add set inet device_access allowed/);
	assert.ok(events.lastIndexOf('check') > events.lastIndexOf('write'));
});

test('disabled policy removes residual runtime rules', t => {
	const { batches } = simulate(t, ['reload'], { control: 0, include: 0 });
	assert.equal(batches.trim(), 'add table inet device_access\ndelete table inet device_access');
});

test('a clean disabled reload never installs chains or edits firewall config', t => {
	const { events, batches, writes } = simulate(t, ['reload'], { control: 0, include: 0, initial: 0 });
	assert.equal(writes, 0);
	assert.doesNotMatch(batches, /chain |add set /);
	assert.ok(!events.some(event => /^(set |delete |commit |reload$)/.test(event)));
});

test('pending UCI changes stop reload before any writes', t => {
	const { events } = simulate(t, ['reload'], { pending: 'device_access.main.enabled=0' }, /有未提交的配置/);
	assert.deepEqual(events, []);
});

test('a failed nft transaction cannot report successful synchronization', t => {
	const { events } = simulate(t, ['reload'], { initial: 0, outcome: 'error' }, /无法同步联网控制规则/);
	assert.deepEqual(events, ['check', 'write']);
});

test('a successful command with missing runtime rules still fails verification', t => {
	const { events } = simulate(t, ['reload'], { initial: 0, outcome: 'unchanged' }, /无法同步联网控制规则/);
	assert.deepEqual(events, ['check', 'write', 'check']);
});

test('read-only status distinguishes failure, absence, drift and lost baseline', t => {
	assert.deepEqual(simulate(t, ['report', 'drift', 'report', 'unreadable', 'report']).events,
		['check', 'healthy', 'check', 'rules_drifted', 'check', 'check_failed']);
	assert.deepEqual(simulate(t, ['report'], { initial: 0 }).events, ['check', 'rules_missing']);
	assert.deepEqual(simulate(t, ['forget', 'report']).events, ['check', 'snapshot_missing']);
});

test('manual repair verifies live rules and refuses stale or unreadable state', t => {
	assert.equal(simulate(t, ['repair', 'repair'], { initial: 0 }).writes, 1);
	assert.equal(simulate(t, ['unreadable', 'repair'], {}, /无法直接修复/).writes, 0);
	assert.equal(simulate(t, ['stale'], { initial: 0 }, /配置已更新/).writes, 0);
	assert.equal(simulate(t, ['repair'], { initial: 0, pending: 'device_access.main.enabled=0' }, /未提交/).writes, 0);
});

function runRPC(t, body, status = 0) {
	const cwd = mkdtempSync(join(tmpdir(), 'device-rpc-'));
	t.after(() => rmSync(cwd, { recursive: true, force: true }));
	const isolated = functions.replaceAll('/var/run/', './').replaceAll('/var/lock/', './')
		.replaceAll('/proc/', './').replaceAll('/etc/device-access', './logs');
	const result = spawnSync('/bin/sh', ['-c', isolated + '\n' + body], { cwd, encoding: 'utf8', timeout: 5000 });
	assert.equal(result.status, status, result.stderr);
	return result;
}

test('fw4 coalesces statistics reloads without running ucode or waiting on the sampler', t => {
	const include = readFileSync('root/usr/libexec/device-access-traffic', 'utf8').replaceAll('/var/run/', './');
	const out = runRPC(t, `
		ucode() { exit 2; }
		flock() { exit 3; }
		for n in 1 2; do
			${include}
		done
		test -f device-access-traffic.reload
	`);
	assert.equal(out.stdout, '');
});

test('a busy statistics switch fails before executing nft or committing UCI', t => {
	const out = runRPC(t, `
		flock() { [ "$2" != 7 ] || { [ "$1" = -xn ] && return 1; exit 2; }; }
		json_load() { :; }; json_is_a() { :; }; json_get_var() { enable=1; }
		get() { return 1; }; check_clean() { :; }
		ucode() { exit 3; }; uci() { exit 4; }
		fail() { echo "$*"; exit 1; }
		set_traffic </dev/null
	`, 1);
	assert.match(out.stdout, /网速统计正忙/);
});

test('health snapshots expire after 30 seconds and reject old formats and future times', t => {
	const out = runRPC(t, `
		echo '100.08 0.00' > uptime
		uptime_ms
		for entry in '70 current state' '69 stale' '101 future' 'old format'; do
			echo "$entry" > device-access-traffic.health
			health_text; echo
		done
	`);
	const lines = out.stdout.trim().split('\n');
	assert.deepEqual(lines.slice(0, 2), ['100080', 'current state']);
	assert.equal(lines.length, 5);
	for (const line of lines.slice(2)) assert.match(line, /已过期/);
});

test('slow discovery preserves RPC output and status and logs only at the threshold', t => {
	const out = runRPC(t, `
		access_log() { echo "$3 $4"; }
		reply_connections() { echo '{"ok":true}'; echo "$end 0" > uptime; return 7; }
		for end in 11.99 12.00; do
			echo '10.00 0' > uptime
			timed_connections
			[ "$?" -eq 7 ] || exit 1
		done
	`);
	assert.equal(out.stdout, '{"ok":true}\n{"ok":true}\n');
	assert.equal(out.stderr.trim(), 'slow-connections 设备发现耗时 2000 毫秒。');
});

test('statistics warnings are rate-limited by cause across sessions', t => {
	const out = runRPC(t, `
		flock() { [ "$1" = -xn ]; }
		get() { return 1; }
		echo '0.27 0.11 0.12' > loadavg
		echo 'MemAvailable: 20480 kB' > meminfo
		echo '30.00 0' > uptime
		for kind in lock lock timeout rules read slow; do traffic_issue "$kind" 1000 1 990; done
		echo '330.00 0' > uptime
		traffic_issue lock 1000 1 990
		cat "$event_log"
	`);
	assert.equal(out.stdout.trim().split('\n').length, 6, out.stderr);
	assert.equal(out.stdout.match(/等待锁超时/g).length, 2);
	for (const issue of ['执行超时', '统计规则异常', '读取失败', '耗时过长']) assert.ok(out.stdout.includes(issue));
});
