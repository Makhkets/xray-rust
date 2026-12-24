'use strict';
// Exercise the package used by remnanode without exposing gRPC on a TCP port.
const {XtlsApi} = require('@remnawave/xtls-sdk');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {socket, op, id, localPort, users, active} = JSON.parse(fs.readFileSync(0, 'utf8'));
// Same URI and abstract-address semantics as the node's app.module.ts.
const {experimental} = require('@grpc/grpc-js');
const {ChannelCredentials} = require('nice-grpc');
experimental.registerResolver('unix-abstract', class {
    static getDefaultAuthority() { return 'localhost'; }
    constructor(uri, resolve) {
        this.resolve = resolve;
        this.address = {path: '\0' + uri.path};
    }
    updateResolution() {
        if (this.ready) return;
        this.ready = true;
        const result = experimental.statusOrFromValue([{addresses: [this.address]}]);
        process.nextTick(() => this.resolve(result, {}, null, ''));
    }
    destroy() { this.ready = false; }
});
const api = new XtlsApi({
    connectionUrl: 'unix-abstract:///' + socket,
    credentials: ChannelCredentials.createInsecure(),
    options: {'grpc.max_receive_message_length': 100000000},
});
const username = 'dynamic';
const tag = 'TLS';

async function unwrap(value) {
    const result = await value;
    if (!result.isOk) throw new Error('SDK rejected the call: ' + result.message);
    return result.data;
}

async function check() {
    const sys = await unwrap(api.stats.getSysStats());
    assert.ok(sys.uptime >= 0);
    const count = () => unwrap(api.handler.getInboundUsersCount(tag));
    if (op === 'load' || op === 'drained') {
        assert.equal(await count(), users);
        assert.equal(await unwrap(api.handler.getInboundUsersCount('REALITY')), users);
        const sample = async () => (await unwrap(api.stats.getUsersStats(true, false))).users;
        if (op === 'drained') {
            for (let i=0; i<100 && (await sample()).length; i++) {
                await new Promise(resolve => setTimeout(resolve, 50));
            }
            assert.equal((await sample()).length, 0);
        } else {
            const rows = await sample();
            assert.equal(rows.length, active);
            assert.equal(new Set(rows.map(r => r.userId)).size, active);
            assert.ok(rows.every(r => r.ips.length === 1 && r.ips[0].ip === '127.0.0.2' &&
                r.traffic.uplink === 4096 && r.traffic.downlink === 4096));
            const usage = await unwrap(api.stats.getAllUsersStats(true));
            assert.equal(usage.users.length, active);
            assert.ok(usage.users.every(r => r.uplink === 4096 && r.downlink === 4096));
            const reset = await sample();
            assert.equal(reset.length, active);
            assert.ok(reset.every(r => r.traffic.uplink === 0 && r.traffic.downlink === 0));
        }
    } else if (op === 'health') {
        assert.equal(await count(), 2);
        const info = await api.router.rawClient.listRule({});
        assert.ok(info.rules.some(item => item.ruleTag === 'mail' && item.tag === 'BLOCK'));
        for (const [port, expected] of [[443, 'DIRECT'], [25, 'BLOCK']]) {
            const route = await api.router.rawClient.testRoute({
                RoutingContext: {InboundTag: tag, Network: 2, TargetDomain: 'dest.example', TargetPort: port},
                FieldSelectors: ['outbound'],
            });
            assert.equal(route.OutboundTag, expected);
        }
    } else if (op === 'add') {
        await unwrap(api.handler.addVlessUser({tag, uuid: id, username, flow: '', level: 0}));
        assert.equal(await count(), 3);
        const data = await unwrap(api.handler.getInboundUsers(tag));
        const entry = data.users.find(item => item.username === username);
        assert.equal(entry.protocol, 'vless');
        assert.ok(entry.vless.id === id);
    } else if (op === 'mixed-add' || op === 'mixed-remove') {
        const add = op === 'mixed-add';
        if (add) {
            await unwrap(api.handler.addShadowsocks2022User({tag: 'SS', username, key: id.key, level: 0}));
            await unwrap(api.handler.addHysteriaUser({tag: 'HY', username, uuid: id.uuid, level: 0}));
        }
        for (const tag of ['SS', 'HY']) {
            if (!add) await unwrap(api.handler.removeUser(tag, username));
            assert.equal(await unwrap(api.handler.getInboundUsersCount(tag)), add ? 2 : 1);
            // The SDK's list decoder does not know Hysteria account types.
            const listed = await api.handler.rawClient.getInboundUsers({tag});
            assert.equal(listed.users.some(user => user.email === username), add);
        }
    } else if (op === 'mixed-stats') {
        const name = 'user>>>' + username + '>>>online';
        const raw = api.stats.rawClient;
        const online = await raw.getAllOnlineUsers({});
        assert.equal(online.users.filter(key => key === name).length, 1);
        const seen = await raw.getStatsOnlineIpList({name});
        assert.equal(Object.keys(seen.ips).length, 1);
        const checkUsage = async (reset, desired) => {
            const {users} = await unwrap(api.stats.getUsersStats(true, reset));
            const matches = users.filter(row => row.userId === username);
            assert.equal(matches.length, 1);
            assert.equal(matches[0].ips.length, 1);
            assert.deepEqual(matches[0].traffic, {uplink: desired, downlink: desired});
        };
        await checkUsage(false, id);
        const usage = await unwrap(api.stats.getAllUsersStats(false));
        const matches = usage.users.filter(row => row.username === username);
        assert.equal(matches.length, 1);
        assert.equal(matches[0].uplink, id);
        assert.equal(matches[0].downlink, id);
        await checkUsage(true, id);
        await checkUsage(false, 0);
    } else if (op === 'events') {
        const raw = api.stats.rawClient;
        const pattern = 'server>>>events>>>';
        const list = async () => (await raw.queryStats({pattern})).stat;
        const stats = await list();
        assert.ok(stats.every(row => /^server>>>events>>>[a-z._]+$/.test(row.name)));
        const values = new Map(stats.map(row => [row.name.slice(pattern.length), row.value]));
        assert.equal(values.size, stats.length);
        for (const key of ['tls.start', 'tls.ready', 'reality.start', 'reality.ready',
                            'reality.forwarded', 'vless.reality', 'vless.tls',
                            'request.tcp', 'tcp.open', 'tcp.relay']) {
            assert.ok(values.get(key) > 0, 'missing event ' + key);
        }
        await assert.rejects(raw.queryStats({pattern, reset: true}), /INVALID_ARGUMENT/);
        const all = await raw.queryStats({pattern: ''});
        assert.ok(all.stat.every(row => !row.name.startsWith(pattern)));
        assert.ok((await list()).every(row => row.value >= values.get(row.name.slice(pattern.length))));
    } else if (op === 'stats') {
        const name = 'user>>>' + username + '>>>online';
        const raw = api.stats.rawClient;
        const online = await raw.getAllOnlineUsers({});
        assert.ok(online.users.includes(name));
        const seen = await raw.getStatsOnlineIpList({name});
        assert.ok(seen.ips['127.0.0.2'] > 0);
        const all = await unwrap(api.stats.getUsersStats(true, false));
        const active = all.users.find(item => item.userId === username);
        assert.equal(active.ips[0].ip, '127.0.0.2');
        assert.deepEqual(active.traffic, {uplink: 4096, downlink: 4096});
        const users = await unwrap(api.stats.getAllUsersStats(true));
        const one = users.users.find(item => item.username === username);
        assert.equal(one.uplink, 4096);
        assert.equal(one.downlink, 4096);
        const counters = await raw.queryStats({pattern: 'user>>>' + username + '>>>'});
        assert.equal(counters.stat.length, 2);
        assert.ok(counters.stat.every(item => item.value === 0));
        for (const prefix of ['inbound>>>TLS', 'outbound>>>DIRECT']) {
            const metric = await raw.getStats({name: prefix + '>>>traffic>>>uplink'});
            assert.ok(metric.stat.value >= 4096);
        }
    } else if (op === 'routed') {
        const route = id => api.router.rawClient.testRoute({
            RoutingContext: {InboundTag: tag, Network: 2, TargetDomain: 'dest.example',
                             TargetPort: 443, LocalIPs: [Buffer.from([127, 0, 0, 1])],
                             LocalPort: localPort, VlessRoute: id},
        });
        for (const [label, expected] of [[37, 'BLOCK'], [39, 'BLOCK'], [40, 'DIRECT'],
                                          [41, 'BLOCK'], [42, 'DIRECT'], [44, 'BLOCK']]) {
            assert.equal((await route(label)).OutboundTag, expected);
        }
        await api.router.rawClient.removeRule({ruleTag: 'routeA'});
        assert.equal((await route(38)).OutboundTag, 'DIRECT');
        assert.equal((await route(44)).OutboundTag, 'BLOCK');
    } else if (op === 'disable-blocker' || op === 'mixed-disable-blocker') {
        const route = () => api.router.rawClient.testRoute({
            RoutingContext: {InboundTag: tag, Network: 2, TargetDomain: 'dest.example',
                             TargetPort: 443, Protocol: 'bittorrent'},
        });
        assert.equal((await route()).OutboundTag, 'RW_TB_OUTBOUND_BLOCK');
        await api.handler.rawClient.removeOutbound({tag: 'RW_TB_OUTBOUND_BLOCK'});
        assert.equal((await route()).OutboundTag, 'DIRECT');
        const info = await api.router.rawClient.listRule({});
        assert.ok(info.rules.some(item => item.ruleTag === 'mail' && item.tag === 'BLOCK'));
        assert.ok(!info.rules.some(item => item.tag === 'RW_TB_OUTBOUND_BLOCK'));
        if (op === 'mixed-disable-blocker') {
            await assert.rejects(api.router.rawClient.removeRule({ruleTag: 'mail'}), /UNIMPLEMENTED.*mixed profile/);
            const unchanged = await api.router.rawClient.listRule({});
            assert.ok(unchanged.rules.some(item => item.ruleTag === 'mail' && item.tag === 'BLOCK'));
            return;
        }
        await api.router.rawClient.removeRule({ruleTag: 'mail'});
        const changed = await api.router.rawClient.listRule({});
        assert.ok(!changed.rules.some(item => item.ruleTag === 'mail'));
    } else if (op === 'remove') {
        await unwrap(api.handler.removeUser(tag, username));
        assert.equal(await count(), 2);
    } else {
        throw new Error('invalid test operation');
    }
}

check().catch(err => {
    console.error('SDK check failed', op, err.message);
    process.exitCode = 1;
}).finally(() => api.channel.close());
