// Both fw4 and the status check use one committed snapshot. An absolute
// path bypasses pending UCI changes, including during LuCI rollback.
import { cursor } from 'uci';
import * as fs from 'fs';

function macList(value) {
	let entries = {};
	for (let item in (type(value) == 'array' ? value : [value || ''])) {
		for (let mac in split(lc(trim(item)), /\s+/)) {
			if (!length(mac))
				continue;
			if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/))
				die('无效的联网控制 MAC 地址');
			entries[mac] = true;
		}
	}
	return join(', ', sort(keys(entries)));
}

function readPolicy() {
	let config = cursor().get_all('/etc/config/device_access');
	let main = config?.main;
	if (main?.enabled !== '1' && main?.enabled !== '0')
		die('无法读取联网控制配置');
	if (main.enabled == '0' || main.backend != 'nft')
		return { enabled: '0' };

	let mode = main.mode || 'whitelist';
	let allowed = main.whitelist, blocked = main.blacklist, archived = [];
	if (mode == 'whitelist') {
		allowed ??= main.mac;
		blocked = null;
		mode = 'deny';
	}
	else if (mode == 'blacklist') {
		blocked ??= main.mac;
		allowed = null;
		mode = 'allow';
	}
	else if (mode == 'rules')
		mode = 'allow';
	else if (mode == 'allow' || mode == 'deny') {
		for (let id, section in config) {
			if (section['.type'] != 'device' || !match(id, /^device_[0-9a-f]{12}$/))
				continue;
			let mac = lc(section.mac || '');
			if (!match(mac, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/) || id != 'device_' + replace(mac, /:/g, ''))
				die('无效的联网控制设备记录');
			if (section.removed == '1')
				push(archived, mac);
		}
	}
	else
		die('无效的联网控制默认模式');

	return { enabled: '1', policy_mode: mode, allowed: macList(allowed), blocked: macList(blocked), archived: macList(archived) };
}

function macMatch(expr, op, set) {
	let test = expr?.match;
	return test?.op == op && test.right == set &&
		test.left?.payload?.protocol == 'ether' && test.left.payload.field == 'saddr';
}

function restricts(expr, name) {
	if (name == 'guest_forward')
		return 'drop' in expr;
	return expr?.goto?.target == (name == 'guest_prerouting' ? 'limited' : name);
}

function active(policy, snapshot) {
	let chains = {}, sets = {};
	for (let item in snapshot.nftables) {
		if (item.chain) {
			let chain = item.chain;
			if (chain.name == 'prerouting' || chain.name == 'forward') {
				if (chain.hook != chain.name || chain.type != 'filter' || chain.policy != 'accept' ||
				    chain.prio !== (chain.name == 'prerouting' ? -300 : -1))
					return false;
			}
			chains[item.chain.name] = [];
		}
		if (item.rule)
			push(chains[item.rule.chain], item.rule.expr);
		if (item.set)
			sets[item.set.name] = item.set;
	}
	if (sets.temporary)
		return false;
	for (let name in ['allowed', 'blocked', 'archived']) {
		if (sets[name]?.type != 'ether_addr' || macList(sets[name].elem) != policy[name])
			return false;
	}
	for (let name in ['prerouting', 'forward', 'lan_prerouting', 'lan_forward', 'limited']) {
		if (!length(chains[name]))
			return false;
	}
	// mac_policy() emits two MAC matches, then an unconditional restriction
	// only in deny mode. Check both hooks on both networks.
	for (let name in ['lan_prerouting', 'lan_forward', 'guest_prerouting', 'guest_forward']) {
		let rules = chains[name + '_policy'];
		let deny = policy.policy_mode == 'deny';
		if (length(rules) != (deny ? 3 : 2) ||
		    !macMatch(rules[0][0], '==', '@allowed') || !macMatch(rules[0][1], '!=', '@archived') ||
		    !('return' in rules[0][2]) ||
		    !macMatch(rules[1][0], '==', '@blocked') || !macMatch(rules[1][1], '!=', '@archived') ||
		    !restricts(rules[1][-1], name) || (deny && !restricts(rules[2][-1], name)))
			return false;
	}
	return true;
}

let policy = readPolicy();
if (ARGV[0] == 'check' || ARGV[0] == 'snapshot') {
	let snapshot = json(fs.stdin.read('all'));
	if (policy.enabled != '1' || !active(policy, snapshot)) {
		if (ARGV[0] == 'snapshot') {
			print('drift');
			exit(0);
		}
		exit(1);
	}
	if (ARGV[0] == 'snapshot') {
		// Keep handles, hooks and every expression, ignoring only live counters.
		for (let item in snapshot.nftables) {
			if (item.set?.elem)
				sort(item.set.elem);
			for (let expr in item.rule?.expr)
				if (expr.counter)
					expr.counter = {};
		}
		print(snapshot);
	}
}
else
	print(policy, '\n');
