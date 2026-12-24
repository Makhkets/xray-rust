'use strict';
// Self-contained harness for the stock remnanode image. The test subcommand
// runs under s6. Never use a real panel, credential, upstream or DNS service.
const fs = require('node:fs');
const {execFileSync, spawn} = require('node:child_process');
const {randomUUID, createHash, sign} = require('node:crypto');
const https = require('node:https');
const net = require('node:net');
const {once} = require('node:events');
const {setTimeout: delay} = require('node:timers/promises');
const assert = require('node:assert/strict');

const read = file => fs.readFileSync('/lab/' + file, 'utf8');
if (process.argv[2] === 'payload') {
    const payload = {
        caCertPem: read('ca.pem'), jwtPublicKey: read('jwt.pub'),
        nodeCertPem: read('server.pem'), nodeKeyPem: read('server.key'),
    };
    process.stdout.write(Buffer.from(JSON.stringify(payload)).toString('base64'));
    process.exit(0);
}

const local = '127.0.0.1';
const tlsPort = 16443;
const realityPort = 443;
const egressPort = 22080;
const id = randomUUID();
const tag = 'TEST_TLS';
const flow = 'xtls-rprx-vision';
const username = '90001';
const expectedNode = read('node-version').toString('utf8');
const mode = read('node-mode');
assert.ok(['loader', 'mounted', 'restored'].includes(mode));
const mounted = mode === 'mounted';
const clientBin = mounted ? '/lab/reference' : '/usr/local/bin/xray';
const stock = execFileSync(clientBin, ['version'], {encoding: 'utf8'}).split(/\s+/)[1];
const candidate = execFileSync('/lab/candidate', ['version'], {encoding: 'utf8'}).split(/\s+/)[1];
assert.ok(/^\d+\.\d+\.\d+$/.test(stock) && /^\d+\.\d+\.\d+$/.test(candidate));
assert.notEqual(stock, candidate);
const ca = read('ca.pem');
const cert = read('server.pem');
const key = read('server.key');
const sha256 = createHash('sha256').update(fs.readFileSync('/lab/candidate')).digest('hex');
const core = {url: 'https://127.0.0.1:23443/candidate', sha256};
const jwtPart = data => Buffer.from(JSON.stringify(data)).toString('base64url');
const now = Math.floor(Date.now() / 1000);
const prefix = jwtPart({alg: 'RS256', typ: 'JWT'}) + '.' + jwtPart({sub: 'test', iat: now, exp: now + 240});
const jwt = prefix + '.' + sign('RSA-SHA256', Buffer.from(prefix), read('jwt.key')).toString('base64url');
const raw = execFileSync(clientBin, ['x25519'], {encoding: 'utf8'});
const pair = Object.fromEntries(raw.trim().split('\n').map(line => line.split(': ')));
const shortId = 'c0dedeadbeef0001';

function request(path, data) {
    return new Promise((resolve, reject) => {
        const payload = data ? JSON.stringify(data) : '';
        const req = https.request({
            ca, hostname: local, port: 23000, path: '/node/' + path,
            cert: read('client.pem'), key: read('client.key'), servername: 'server.example',
            method: data ? 'POST' : 'GET', agent: false, timeout: 27000,
            headers: {authorization: 'Bearer ' + jwt, 'content-type': 'application/json',
                      'content-length': Buffer.byteLength(payload)},
        }, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => {
                if (res.statusCode >= 300) return reject(new Error(path + ' HTTP ' + res.statusCode));
                try {
                    const value = JSON.parse(Buffer.concat(chunks).toString());
                    if (value.response == null) return reject(new Error(path + ' empty response'));
                    resolve(value.response);
                } catch { reject(new Error(path + ' malformed response')); }
            });
        });
        req.on('timeout', () => req.destroy(new Error(path + ' timeout')));
        req.on('error', reject);
        req.end(payload);
    });
}

const webTransports = {
    grpc: {port: 24435, settings: {network: 'grpc', grpcSettings: {serviceName: 'example'}}},
    xhttp: {port: 24436, settings: {network: 'xhttp', xhttpSettings: {path: '/unit', mode: 'auto'}}},
    ws: {port: 24437, settings: {network: 'ws', wsSettings: {path: '/socket', host: 'server.example'}}},
};

function startParams(custom, dual) {
    const inbound = {listen: local, protocol: 'vless',
        sniffing: {enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true, metadataOnly: false},
        settings: {
        decryption: 'none', flow, clients: [{id, email: username}],
    }};
    const inbounds = [
        {...inbound, tag, port: dual ? tlsPort : realityPort,
            settings: {...inbound.settings, fallbacks: [
                {dest: local + ':18081', xver: 0}, {dest: local + ':18082', xver: 0, alpn: 'h2'},
            ]},
            streamSettings: {network: 'tcp', security: 'tls',
                sockopt: {tcpKeepAliveIdle: 90, tcpKeepAliveInterval: 30},
                tlsSettings: {certificates: [{certificateFile: '/lab/server.pem', keyFile: '/lab/server.key',
                                               usage: 'encipherment', ocspStapling: 3600}],
                              minVersion: '1.2', maxVersion: '1.3', rejectUnknownSni: false,
                              alpn: ['h2', 'http/1.1']}}},
        {...inbound, tag: 'TEST_REALITY', port: realityPort, settings: {...inbound.settings, flow},
            streamSettings: {network: 'raw', security: 'reality', realitySettings: {
                target: local + ':' + tlsPort, privateKey: pair.PrivateKey,
                serverNames: ['server.example'], shortIds: [shortId], xver: 0, show: false,
            }}},
    ];
    if (!dual) inbounds.pop();
    else {
        for (const [transport, {port, settings}] of Object.entries(webTransports)) {
            inbounds.push({
                ...inbound, tag: transport.toUpperCase(), port,
                settings: {decryption: 'none', flow: '', clients: [{id, email: username}]},
                streamSettings: {...inbounds[transport === 'ws' ? 0 : 1].streamSettings, ...settings},
            });
        }
    }
    const authenticated = suffix => ({
        tag: 'SOCKS_' + suffix, protocol: 'socks',
        settings: {servers: [{address: local, port: 22081, users: [{user: 'test', pass: randomUUID()}]}]},
    });
    const extra = suffix => ({
        tag: 'EXTRA_' + suffix, protocol: 'vless',
        settings: {vnext: [{address: local, port: 22082, users: [{id: randomUUID(), encryption: 'none', flow}]}]},
        streamSettings: {network: 'raw', security: 'tls', tlsSettings: {
            serverName: 'outbound.example', fingerprint: dual ? 'firefox' : 'edge', alpn: ['h2','http/1.1'],
        }},
    });
    return {
        internals: {forceRestart: true, hashes: {emptyConfig: 'fixture', inbounds:
            inbounds.map(item => ({usersCount: 1, tag: item.tag, hash: 'fixture'}))}},
        xrayConfig: {
            log: {loglevel: 'warning'}, inbounds,
            outbounds: [{tag: 'DIRECT', protocol: 'freedom'}, {tag: 'BLOCK', protocol: 'blackhole'},
                        authenticated(1), authenticated(2),
                        {tag: 'RELAY', protocol: 'socks', settings: {address: local, port: egressPort}},
                        extra(1), extra(2)],
            routing: {
                rules: [
                    {type: 'field', ip: ['geoip:private'], outboundTag: 'BLOCK'},
                    {type: 'field', protocol: ['bittorrent'], outboundTag: 'BLOCK'},
                    {type: 'field', network: 'tcp', port: '25,465,587', ruleTag: 'mail', outboundTag: 'BLOCK'},
                    {type: 'field', domain: ['full:echo.example'], network: 'tcp', balancerTag: 'LOAD'},
                    {type: 'field', domain: ['full:secondary.example'], network: 'tcp', balancerTag: 'PING'},
                    {type: 'field', network: 'tcp,udp', outboundTag: 'BLOCK'},
                ],
                balancers: [
                    {tag: 'LOAD', selector: ['SOCKS_'], fallbackTag: 'RELAY', strategy: {
                        type: 'leastLoad', settings: {maxRTT: '2s', expected: 1, tolerance: 0.1}}},
                    {tag: 'PING', selector: ['EXTRA_'], fallbackTag: 'BLOCK', strategy: {type: 'leastPing'}},
                ],
            },
            burstObservatory: {subjectSelector: ['SOCKS_', 'EXTRA_'], pingConfig: {
                destination: 'https://probe.example/health', interval: '3m', timeout: '5s', sampling: 2,
            }},
            geodata: custom ? {core} : {},
        },
    };
}

function reader(socket) {
    const iter = socket[Symbol.asyncIterator]();
    let pending = Buffer.alloc(0);
    return async n => {
        while (pending.length < n) {
            const {value, done} = await iter.next();
            if (done) throw new Error('test stream closed');
            pending = Buffer.concat([pending, value]);
        }
        const data = pending.subarray(0, n);
        pending = pending.subarray(n);
        return data;
    };
}

// A local SOCKS endpoint which only echoes its own test domain. No dial.
async function echo(sock) {
    sock.setTimeout(8000, () => sock.destroy());
    const next = reader(sock);
    const greeting = await next(2);
    assert.equal(greeting[0], 5);
    await next(greeting[1]);
    sock.write(Buffer.from([5, 0]));
    assert.deepEqual(await next(4), Buffer.from([5, 1, 0, 3]));
    const name = await next((await next(1))[0]);
    assert.equal(name.toString(), 'echo.example');
    await next(2);
    sock.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
    const data = await next(8192);
    sock.end(data);
}

async function transfer(user, reality, legacy = false, web = null) {
    const security = reality ? 'reality' : 'tls';
    const port = web?.port || realityPort;
    const settings = {serverName: 'server.example', fingerprint: reality || legacy || web ? 'firefox' : 'edge'};
    if (reality) Object.assign(settings, {password: pair['Password (PublicKey)'], shortId});
    else Object.assign(settings, {disableSystemRoot: true, certificates: [{certificateFile: '/lab/ca.pem', usage: 'verify'}]});
    const client = {
        log: {loglevel: 'warning'},
        inbounds: [{listen: local, protocol: 'socks', port: 23999, settings: {auth: 'noauth'}}],
        outbounds: [{protocol: 'vless', settings: {vnext: [{address: local, port,
            users: [{id: user, flow: web ? '' : flow, encryption: 'none'}]}]},
            streamSettings: {network: 'raw', security, [security + 'Settings']: settings, ...web?.settings}}],
    };
    const child = spawn(clientBin, ['run', '-config', 'stdin:', '-format', 'json'],
                        {stdio: ['pipe', 'ignore', 'ignore']});
    child.stdin.end(JSON.stringify(client));
    let sock;
    try {
        for (let i = 0; i < 80; i++) {
            sock = net.connect(23999, local);
            try { await once(sock, 'connect'); break; }
            catch { sock.destroy(); sock = null; await delay(50); }
        }
        if (!sock) throw new Error('reference client failed to start');
        sock.setTimeout(7000, () => sock.destroy());
        const next = reader(sock);
        sock.write(Buffer.from([5, 1, 0]));
        assert.deepEqual(await next(2), Buffer.from([5, 0]));
        const name = Buffer.from('echo.example');
        sock.write(Buffer.concat([Buffer.from([5, 1, 0, 3, name.length]), name, Buffer.from([1, 187])]));
        const response = await next(4);
        assert.equal(response[1], 0);
        await next(response[3] === 4 ? 18 : 6);
        const data = Buffer.alloc(8192, 0x5a);
        sock.write(data);
        assert.deepEqual(await next(data.length), data);
    } finally {
        sock?.destroy();
        if (child.exitCode === null && child.signalCode === null) {
            child.kill();
            await once(child, 'close');
        }
    }
}

async function start(custom, dual = false, checksumMismatch = false, separate = false) {
    const params = startParams(custom, dual);
    if (separate) {
        const inbound = params.xrayConfig.inbounds[1];
        inbound.streamSettings.sockopt = {tcpFastOpen: true, tcpUserTimeout: 30000};
        const limit = {afterBytes: 16384, bytesPerSec: 4096, burstBytesPerSec: 8192};
        Object.assign(inbound.streamSettings.realitySettings, {
            limitFallbackUpload: limit, limitFallbackDownload: limit,
        });
        params.xrayConfig.inbounds = [inbound];
        params.internals.hashes.inbounds = params.internals.hashes.inbounds.filter(i => i.tag === inbound.tag);
    }
    if (checksumMismatch) params.xrayConfig.geodata.core = {...core, sha256: '0'.repeat(64)};
    const value = await request('xray/start', params);
    if (!value.isStarted) throw new Error('node could not start core');
    const actual = fs.readlinkSync('/usr/local/bin/rw-core');
    const expected = '/usr/local/bin/' + (custom ? 'xray-custom' : 'xray');
    assert.equal(actual, expected);
    if (custom || mounted) assert.equal(createHash('sha256').update(fs.readFileSync(actual)).digest('hex'), sha256);
    const health = await request('xray/healthcheck');
    assert.equal(health.isAlive, true);
    assert.equal(health.nodeVersion, expectedNode);
    assert.equal(health.xrayVersion, custom || mounted ? candidate : stock);
    console.log('PASS node', health.nodeVersion, custom ? 'candidate' : mounted ? 'mounted' : 'stock',
                'version', health.xrayVersion);
}

async function main() {
    // Origin for the real core loader. The node only receives the file in
    // this namespace and verifies the expected digest before switching.
    let downloads = 0;
    const web = https.createServer({cert, key}, (req, res) => {
        if (req.url !== '/candidate') { res.writeHead(404).end(); return; }
        downloads++;
        res.setHeader('content-type', 'application/octet-stream');
        res.setHeader('content-length', fs.statSync('/lab/candidate').size);
        fs.createReadStream('/lab/candidate').pipe(res);
    });
    web.listen(23443, local);
    await once(web, 'listening');
    const proxy = net.createServer(sock => echo(sock).catch(() => sock.destroy()));
    proxy.listen(egressPort, local);
    await once(proxy, 'listening');
    try {
        for (let retry = 0; ; retry++) {
            try { await request('xray/healthcheck'); break; }
            catch (err) {
                if (retry >= 100 || err.code !== 'ECONNREFUSED') throw err;
                await delay(100);
            }
        }
        const mount = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n')
            .map(row => row.split(' ')).find(cols => cols[4] === '/usr/local/bin/xray');
        if (mounted) assert.ok(mount && mount[5].split(',').includes('ro'));
        else assert.equal(mount, undefined);
        if (mode === 'restored') {
            await start(false);
            await transfer(id, false);
            assert.equal(downloads, 0);
            console.log('PASS recreated without bind or core setting, stock transfer');
            await request('xray/stop');
            return;
        }
        if (!mounted) {
            await start(false, false, true);
            assert.equal(downloads, 1);
            assert.equal(fs.existsSync('/usr/local/bin/xray-custom.staged'), false);
            assert.equal(fs.existsSync('/usr/local/bin/xray-custom'), false);
            await transfer(id, false);
            console.log('PASS incorrect checksum leaves bundled core and traffic intact');
        }
        await start(!mounted);
        assert.equal(downloads, mounted ? 0 : 2);
        await transfer(id, false);
        console.log('PASS Go client through managed TLS on 443 with geoip, balancer fallback and local SOCKS');
        const other = randomUUID();
        const hashData = {vlessUuid: other};
        const name = '90002';
        const add = await request('handler/add-user', {
            data: [{type: 'vless', tag, username: name, uuid: other, flow}], hashData,
        });
        assert.equal(add.success, true);
        await transfer(other, false);
        const stats = await request('stats/get-users-stats', {reset: true});
        const item = stats.users.find(row => row.username === name);
        assert.ok(item && item.uplink >= 8192 && item.downlink >= 8192);
        const drop = await request('handler/remove-user', {username: name, hashData});
        assert.equal(drop.success, true);
        await assert.rejects(transfer(other, false), /test stream closed|reset|ECONNRESET/i);
        console.log('PASS node REST add, data, usage, delete and access rejection');
        await start(!mounted, true);
        assert.equal(downloads, mounted ? 0 : 2);
        await transfer(id, true);
        await transfer(id, false, true);
        console.log('PASS forced restart and REALITY plus local legacy TLS on one public port');
        for (const [transport, web] of Object.entries(webTransports)) {
            await transfer(id, transport !== 'ws', false, web);
            console.log('PASS managed', transport, 'and RAW listeners together');
        }
        await start(!mounted, true, false, true);
        const site = https.createServer({cert, key}, (_, res) => res.end('independent TLS'));
        site.listen(tlsPort, local);
        await once(site, 'listening');
        try {
            await transfer(id, true);
            await new Promise((resolve, reject) => {
                const req = https.get({host: local, port: realityPort, servername: 'server.example',
                    ca, timeout: 5000, agent: false}, res => {
                    let body = '';
                    res.on('data', data => { body += data; });
                    res.on('error', reject);
                    res.on('end', () => body === 'independent TLS' ? resolve() : reject(new Error('TLS payload')));
                });
                req.on('error', reject);
                req.on('timeout', () => req.destroy(new Error('independent TLS timeout')));
            });
        } finally {
            site.close();
            await once(site, 'close');
        }
        console.log('PASS approved independent TLS origin under node supervision');
        await start(false);
        await transfer(id, false);
        assert.equal(downloads, mounted ? 0 : 2);
        console.log(mounted ? 'PASS bind persisted across core restarts, no downloads' :
                              'PASS restore bundled core and transfer');
        await request('xray/stop');
    } finally {
        web.close();
        proxy.close();
    }
}

main().then(() => process.exit(0)).catch(err => {
    console.error('Node lab failure:', err.name, err.code || '', String(err.message).slice(0,180));
    process.exit(1);
});
