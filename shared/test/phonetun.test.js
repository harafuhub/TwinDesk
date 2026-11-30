// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// Phone's internet › All apps (shared/phonetun.js): the keys, the client's configuration and flags,
// its lines, and the whole flow with a stand-in for relaywg-client on the pipe (no administrator,
// no adapter): asked with this computer's key, started once the phone says on, READY and STATS
// shown, DISCONNECT and the pipe closed when switched off; a declined prompt isn't asked again.
// Run with: node --test shared/test/phonetun.test.js
'use strict';

const assert = require('assert');
const os = require('os');
const path = require('path');
const net = require('net');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { test } = require('node:test');

const { PhoneTun, keyPair, toHex, ipcConfig, clientArgs, parseLine, pickEndpoint } = require('../phonetun.js');

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 3000) => { const end = Date.now() + ms; while (!fn()) { if (Date.now() > end) throw new Error('timed out'); await tick(10); } };

test('key pairs are X25519 pairs that agree', () => {
  const a = keyPair();
  const b = keyPair();
  for (const k of [a.priv, a.pub]) assert.strictEqual(Buffer.from(k, 'base64').length, 32);
  const jwk = (k) => crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: Buffer.from(k.priv, 'base64').toString('base64url'), x: Buffer.from(k.pub, 'base64').toString('base64url') }, format: 'jwk' });
  const pub = (k) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(k.pub, 'base64').toString('base64url') }, format: 'jwk' });
  assert.deepStrictEqual(crypto.diffieHellman({ privateKey: jwk(a), publicKey: pub(b) }), crypto.diffieHellman({ privateKey: jwk(b), publicKey: pub(a) }));
});

test('config, flags and lines as relaywg-client takes them', () => {
  const b64 = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
  assert.strictEqual(toHex(b64), '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  assert.throws(() => toHex('AAEC'));
  assert.deepStrictEqual(ipcConfig({ priv: b64, phoneKey: b64, endpoint: '192.168.1.5:51820' }), [
    `private_key=${toHex(b64)}`, `public_key=${toHex(b64)}`, 'endpoint=192.168.1.5:51820', 'allowed_ip=0.0.0.0/0', 'persistent_keepalive_interval=25']);
  assert.throws(() => ipcConfig({ priv: b64, phoneKey: b64, endpoint: '' }));
  assert.deepStrictEqual(clientArgs({ pipe: 'twindesk-wg-abc123' }),
    ['-name', 'TwinDesk', '-address', '10.13.37.2/32', '-routes', '0.0.0.0/0', '-dns', '10.13.37.1', '-allow-lan', '-emit-stats', '-config-pipe', 'twindesk-wg-abc123']);
  assert.strictEqual(clientArgs({ address: 'x y', dns: 'evil', pipe: 'twindesk-wg-abc123' })[3], '10.13.37.2/32');
  assert.throws(() => clientArgs({ pipe: 'a b' }));
  assert.deepStrictEqual(parseLine('READY\r'), { k: 'ready' });
  assert.deepStrictEqual(parseLine('STATS rx=10 tx=20'), { k: 'stats', rx: 10, tx: 20 });
  assert.deepStrictEqual(parseLine('NO-HANDSHAKE'), { k: 'nohandshake' });
  assert.deepStrictEqual(parseLine('whatever'), { k: '' });
  assert.strictEqual(pickEndpoint({ address: '::ffff:192.168.1.7' }, { port: 51820, addrs: ['10.0.0.2'] }), '192.168.1.7:51820');
  assert.strictEqual(pickEndpoint({ address: '127.0.0.1' }, { port: 51821, addrs: ['10.0.0.2'] }), '10.0.0.2:51821');
  assert.strictEqual(pickEndpoint({ address: '127.0.0.1' }, { port: 51821, addrs: [] }), '');
});

// relaywg-client as its pipe protocol says (cmd/relaywg-client/main.go), connected by the "launch".
function fakeClient({ answer = 'READY' } = {}) {
  const st = { config: [], args: null, disconnected: false, closed: false, launches: 0, endpoints: [] };
  st.launch = (exe, args) => {
    st.launches++;
    st.args = args;
    const pipe = args[args.indexOf('-config-pipe') + 1];
    const s = net.connect(pipePath(pipe));
    s.setEncoding('utf8');
    let buf = '';
    let configured = false;
    s.on('data', (d) => {
      buf += d;
      let n;
      while ((n = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, n);
        buf = buf.slice(n + 1);
        if (!configured) {
          if (line === 'END-CONFIG') { configured = true; s.write(answer + '\n'); if (answer === 'READY') s.write('STATS rx=2000000 tx=1000000\n'); } else st.config.push(line);
        } else if (line === 'DISCONNECT') st.disconnected = true;
        else if (line.startsWith('ENDPOINT ')) st.endpoints.push(line.slice(9));
      }
    });
    s.on('close', () => { st.closed = true; });
    s.on('error', () => {});
    st.sock = s;
    return Promise.resolve();
  };
  return st;
}

const pipeDir = process.platform === 'win32' ? '\\\\.\\pipe\\' : os.tmpdir() + path.sep;
const pipePath = (name) => pipeDir + name;

function makeHub() {
  const server = new EventEmitter();
  const sent = [];
  server.sendToClient = (m) => sent.push(m);
  const hub = { settings: { phoneNet: true, phoneNetMode: 'tunnel' }, save() {}, server, phone: { name: 'Phone', address: '192.168.1.7', transport: 'ip' } };
  return { hub, sent, say: (m) => server.emit('t:phonetun.state', m, hub.phone) };
}

const phoneKey = keyPair().pub;
const on = { can: true, state: 'on', port: 51820, key: phoneKey, addrs: ['192.168.1.7'], vpn: true, address: '10.13.37.2/32', dns: '10.13.37.1' };

test('asks with its key, starts the client once the phone is on, shows traffic, stops cleanly', async () => {
  const { hub, sent, say } = makeHub();
  const fc = fakeClient();
  const tun = new PhoneTun(hub, { exe: __filename, platform: 'win32', launch: fc.launch, pipeDir, log: () => {} });
  tun.started();
  say({ can: true, state: 'off' });
  assert.strictEqual(sent.length, 1);
  assert.strictEqual(sent[0].t, 'phonetun');
  assert.strictEqual(sent[0].on, true);
  assert.strictEqual(Buffer.from(sent[0].key, 'base64').length, 32);
  assert.strictEqual(tun.view.state, 'starting');
  say(on);
  await until(() => tun.view.state === 'on' && tun.view.down > 0);
  assert.strictEqual(fc.launches, 1);
  assert.ok(fc.args.includes('-allow-lan'));
  assert.ok(fc.config.includes('endpoint=192.168.1.7:51820'));
  assert.ok(fc.config.includes(`public_key=${toHex(phoneKey)}`));
  assert.ok(fc.config.some((l) => /^private_key=[0-9a-f]{64}$/.test(l)));
  assert.strictEqual(tun.view.down, 2000000);
  assert.strictEqual(tun.view.vpn, true);
  say(on); // the same state again: no second client
  await tick();
  assert.strictEqual(fc.launches, 1);
  // The phone moves to another address: the tunnel follows.
  say({ ...on, addrs: ['192.168.1.9'] });
  hub.phone.address = '192.168.1.9';
  say({ ...on, addrs: ['192.168.1.9'], vpn: false });
  await until(() => fc.endpoints.length === 1);
  assert.deepStrictEqual(fc.endpoints, ['192.168.1.9:51820']);
  // Switched to the proxy: the client is told and its pipe closed, the phone told off.
  hub.settings.phoneNetMode = 'proxy';
  tun.sync();
  await until(() => fc.closed);
  assert.strictEqual(fc.disconnected, true);
  assert.deepStrictEqual(sent[sent.length - 1], { t: 'phonetun', on: false });
  assert.strictEqual(tun.view.state, 'off');
});

test('the phone not answering is an error, and not retried until switched off and on', async () => {
  const { hub, sent, say } = makeHub();
  const fc = fakeClient({ answer: 'NO-HANDSHAKE' });
  const tun = new PhoneTun(hub, { exe: __filename, platform: 'win32', launch: fc.launch, pipeDir, log: () => {} });
  tun.started();
  say(on);
  await until(() => tun.view.state === 'error');
  assert.match(tun.view.why, /didn’t answer/);
  say(on);
  await tick();
  assert.strictEqual(fc.launches, 1);
  // Off and on: a new key, asked again.
  hub.settings.phoneNet = false;
  tun.sync();
  hub.settings.phoneNet = true;
  tun.error = '';
  tun.sync();
  assert.strictEqual(sent.filter((m) => m.on === true).length, 2);
  say({ ...on, key: keyPair().pub });
  await until(() => fc.launches === 2);
  tun.close();
});

test('a declined prompt says so; no tunnel without the client, nothing on other systems', async () => {
  const { hub, say } = makeHub();
  const tun = new PhoneTun(hub, { exe: __filename, platform: 'win32', launch: () => Promise.reject(new Error('Administrator permission wasn’t given')), pipeDir, log: () => {} });
  tun.started();
  say(on);
  await until(() => tun.view.state === 'error');
  assert.strictEqual(tun.view.why, 'Administrator permission wasn’t given');
  tun.close();

  const b = makeHub();
  const none = new PhoneTun(b.hub, { exe: path.join(__dirname, 'no-such.exe'), platform: 'win32', log: () => {} });
  none.started();
  b.say(on);
  assert.strictEqual(b.sent.length, 0);
  assert.strictEqual(none.view.can, false);

  const c = makeHub();
  const mac = new PhoneTun(c.hub, { exe: __filename, platform: 'darwin', log: () => {} });
  mac.started();
  c.say(on);
  assert.strictEqual(c.sent.length, 0);
});
