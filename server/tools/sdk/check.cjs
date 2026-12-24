'use strict';
// Exercise the package used by remnanode without exposing gRPC on a TCP port.
const {XtlsApi} = require('@remnawave/xtls-sdk');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {socket, op, id} = JSON.parse(fs.readFileSync(0, 'utf8'));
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
    if (op === 'health') {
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
    } else if (op === 'disable-blocker') {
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
