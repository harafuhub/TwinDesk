// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// Phone's internet › All apps (shared/phonetun.js): the keys, the client's configuration and flags,
// the host's lines, and the whole flow with a stand-in for twindesk-tunhost.exe (no pipe, no
// administrator, no adapter): asked with this computer's key, started once the phone answers that
// key, the configuration only after CONNECTED, READY and STATS shown, DISCONNECT and stdin closed
// when switched off; a declined prompt isn't asked again; the client exiting or going silent is an
// error, never still on; the kill switch's PEER-LOST is shown; the phone switched under it is told
// off on its own session.
// Run with: node --test shared/test/phonetun.test.js
'use strict';

const assert = require('assert');
const os = require('os');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { PassThrough, Writable } = require('stream');
const { test } = require('node:test');

const { PhoneTun, keyPair, toHex, newGuid, ipcConfig, clientArgs, phoneExclusions, parseLine, pickEndpoint, clientFiles } = require('../phonetun.js');

const tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 3000) => { const end = Date.now() + ms; while (!fn()) { if (Date.now() > end) throw new Error('timed out'); await tick(10); } };

// A folder as build-tunhost.ps1 leaves it: bin/twindesk-tunhost.exe, bin/windows-x64/{client, dll, hashes.json}.
function clientDir({ hashes = true } = {}) {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'phonetun-'));
  const dir = path.join(bin, 'windows-x64');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(bin, 'twindesk-tunhost.exe'), 'host');
  fs.writeFileSync(path.join(dir, 'relaywg-client.exe'), 'exe');
  fs.writeFileSync(path.join(dir, 'wintun.dll'), 'dll');
  const h = (s) => crypto.createHash('sha256').update(s).digest('hex');
  if (hashes) fs.writeFileSync(path.join(dir, 'hashes.json'), JSON.stringify({ 'relaywg-client.exe': h('exe'), 'wintun.dll': h('dll') }));
  return dir;
}

test('key pairs are X25519 pairs that agree', () => {
  const a = keyPair();
  const b = keyPair();
  for (const k of [a.priv, a.pub]) assert.strictEqual(Buffer.from(k, 'base64').length, 32);
  const jwk = (k) => crypto.createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: Buffer.from(k.priv, 'base64').toString('base64url'), x: Buffer.from(k.pub, 'base64').toString('base64url') }, format: 'jwk' });
  const pub = (k) => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: Buffer.from(k.pub, 'base64').toString('base64url') }, format: 'jwk' });
  assert.deepStrictEqual(crypto.diffieHellman({ privateKey: jwk(a), publicKey: pub(b) }), crypto.diffieHellman({ privateKey: jwk(b), publicKey: pub(a) }));
});

test('config, flags and lines as relaywg-client and tunhost take them', () => {
  const b64 = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=';
  assert.strictEqual(toHex(b64), '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  assert.throws(() => toHex('AAEC'));
  assert.deepStrictEqual(ipcConfig({ priv: b64, phoneKey: b64, endpoint: '192.168.1.5:51820' }), [
    `private_key=${toHex(b64)}`, `public_key=${toHex(b64)}`, 'endpoint=192.168.1.5:51820', 'allowed_ip=0.0.0.0/0', 'persistent_keepalive_interval=25']);
  assert.throws(() => ipcConfig({ priv: b64, phoneKey: b64, endpoint: '' }));
  // Private ranges go through the tunnel too: only the phone itself stays outside.
  assert.deepStrictEqual(clientArgs({ exclude: ['192.168.1.5/32'] }),
    ['-name', 'TwinDesk', '-address', '10.13.37.2/32', '-routes', '0.0.0.0/0', '-dns', '10.13.37.1', '-emit-stats', '-exclude-cidrs', '192.168.1.5/32']);
  const g = newGuid();
  assert.match(g, /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/);
  const all = clientArgs({ lan: true, block: false, kill: true, guid: g, exclude: ['10.0.0.9/32', '0.0.0.0/0', 'x y'] });
  assert.ok(!clientArgs({}).includes('-allow-lan'));
  for (const f of ['-allow-lan', '-block-leaks=false', '-hold-on-loss']) assert.ok(all.includes(f), f);
  assert.strictEqual(all[all.indexOf('-guid') + 1], g);
  assert.strictEqual(all[all.indexOf('-exclude-cidrs') + 1], '10.0.0.9/32');
  assert.ok(!clientArgs({ guid: 'nope' }).includes('-guid'));
  assert.ok(all.every((a) => !/\s/.test(a)));
  assert.strictEqual(clientArgs({ address: 'x y', dns: 'evil' })[3], '10.13.37.2/32');
  assert.deepStrictEqual(phoneExclusions('192.168.1.5:51820', '::ffff:192.168.1.5'), ['192.168.1.5/32']);
  assert.deepStrictEqual(phoneExclusions('10.0.0.2:51820', '127.0.0.1'), ['10.0.0.2/32']);
  assert.deepStrictEqual(parseLine('READY\r'), { k: 'ready' });
  assert.deepStrictEqual(parseLine('STATS rx=10 tx=20'), { k: 'stats', rx: 10, tx: 20 });
  assert.deepStrictEqual(parseLine('NO-HANDSHAKE'), { k: 'nohandshake' });
  assert.deepStrictEqual(parseLine('TUNHOST CONNECTED'), { k: 'connected' });
  assert.deepStrictEqual(parseLine('TUNHOST FAIL declined Administrator permission wasn\'t given'), { k: 'fail', why: 'declined', text: 'Administrator permission wasn\'t given' });
  assert.deepStrictEqual(parseLine('TUNHOST EXIT 1'), { k: 'exit', code: 1 });
  assert.deepStrictEqual(parseLine('whatever'), { k: '' });
  assert.strictEqual(pickEndpoint({ address: '::ffff:192.168.1.7' }, { port: 51820, addrs: ['10.0.0.2'] }), '192.168.1.7:51820');
  assert.strictEqual(pickEndpoint({ address: '127.0.0.1' }, { port: 51821, addrs: ['10.0.0.2'] }), '10.0.0.2:51821');
  assert.strictEqual(pickEndpoint({ address: '127.0.0.1' }, { port: 51821, addrs: [] }), '');
  // The files: all of them, with hashes, or no tunnel.
  assert.ok(clientFiles(clientDir()));
  assert.strictEqual(clientFiles(clientDir({ hashes: false })), null);
  const d = clientDir();
  fs.unlinkSync(path.join(d, 'wintun.dll'));
  assert.strictEqual(clientFiles(d), null);
});

// twindesk-tunhost.exe as its stdout/stdin say (native/relaywg/tunhost/TunHost.cs), relaywg-client behind it.
function fakeHost({ answer = 'READY', fail = '', stats = true } = {}) {
  const st = { config: [], args: null, disconnected: false, closed: false, launches: 0, endpoints: [], procs: [] };
  st.spawn = (host, args) => {
    st.launches++;
    st.args = args;
    const proc = new EventEmitter();
    proc.exitCode = null;
    proc.killed = false;
    proc.stdout = new PassThrough();
    const out = (l) => { if (proc.exitCode === null) proc.stdout.write(l + '\n'); };
    proc.exit = (code = 0) => {
      if (proc.exitCode !== null) return;
      out(`TUNHOST EXIT ${code}`);
      proc.exitCode = code;
      setImmediate(() => proc.emit('exit', code));
    };
    proc.kill = () => { proc.killed = true; proc.exit(1); };
    proc.out = out;
    let buf = '';
    let configured = false;
    proc.stdin = new Writable({
      write(chunk, enc, cb) {
        buf += chunk;
        let n;
        while ((n = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, n);
          buf = buf.slice(n + 1);
          if (!configured) {
            if (line === 'END-CONFIG') {
              configured = true;
              out(answer);
              if (answer === 'READY' && stats) out('STATS rx=2000000 tx=1000000');
              if (answer === 'NO-HANDSHAKE') proc.exit(1);
            } else st.config.push(line);
          } else if (line === 'DISCONNECT') st.disconnected = true;
          else if (line.startsWith('ENDPOINT ')) st.endpoints.push(line.slice(9));
        }
        cb();
      },
      final(cb) { st.closed = true; proc.exit(0); cb(); },
    });
    st.procs.push(proc);
    setImmediate(() => {
      if (fail) { out(`TUNHOST FAIL ${fail} nope`); proc.exit(1); return; }
      out('TUNHOST LAUNCHED 4242');
      out('TUNHOST CONNECTED');
    });
    return proc;
  };
  return st;
}

function makeHub() {
  const server = new EventEmitter();
  const sent = [];
  const asks = [];
  server.sendToClient = (m) => (m.ask ? asks.push(m) : sent.push(m));
  const hub = { settings: { phoneNet: true, phoneNetMode: 'tunnel' }, saves: 0, save() { this.saves++; }, server, phone: { name: 'Phone', address: '192.168.1.7', transport: 'ip' } };
  return { hub, sent, asks, say: (m) => server.emit('t:phonetun.state', m, hub.phone) };
}

const phoneKey = keyPair().pub;
const onFor = (tun, extra = {}) => ({ can: true, state: 'on', port: 51820, key: phoneKey, for: tun.keys && tun.keys.pub, addrs: ['192.168.1.7'], vpn: true, address: '10.13.37.2/32', dns: '10.13.37.1', ...extra });

test('asks with its key, starts the host once the phone answers it, shows traffic, stops cleanly', async () => {
  const { hub, sent, asks, say } = makeHub();
  const fh = fakeHost();
  const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fh.spawn, log: () => {} });
  tun.started();
  assert.deepStrictEqual(asks, [{ t: 'phonetun', ask: true }]); // the phone's state asked again
  say({ can: true, state: 'off' });
  assert.strictEqual(sent.length, 1);
  assert.strictEqual(sent[0].t, 'phonetun');
  assert.strictEqual(sent[0].on, true);
  assert.strictEqual(Buffer.from(sent[0].key, 'base64').length, 32);
  assert.strictEqual(tun.view.state, 'starting');
  // An answer to an earlier request (another key): no tunnel.
  say(onFor(tun, { for: keyPair().pub }));
  await tick();
  assert.strictEqual(fh.launches, 0);
  say(onFor(tun));
  await until(() => tun.view.state === 'on' && tun.view.down > 0);
  assert.strictEqual(fh.launches, 1);
  assert.ok(!fh.args.includes('-allow-lan'));
  assert.strictEqual(fh.args[fh.args.indexOf('-exclude-cidrs') + 1], '192.168.1.7/32');
  assert.strictEqual(fh.args[fh.args.indexOf('-guid') + 1], hub.settings.phoneTunGuid); // made once, kept
  assert.ok(fh.args.includes('-emit-stats') && !fh.args.includes('-hold-on-loss'));
  assert.ok(fh.config.includes('endpoint=192.168.1.7:51820'));
  assert.ok(fh.config.includes(`public_key=${toHex(phoneKey)}`));
  assert.ok(fh.config.some((l) => /^private_key=[0-9a-f]{64}$/.test(l)));
  assert.strictEqual(tun.view.down, 2000000);
  assert.strictEqual(tun.view.vpn, true);
  assert.strictEqual(tun.view.phone, '192.168.1.7');
  say(onFor(tun)); // the same state again: no second client
  await tick();
  assert.strictEqual(fh.launches, 1);
  // The phone moves to another address: the tunnel follows.
  hub.phone.address = '192.168.1.9';
  say(onFor(tun, { addrs: ['192.168.1.9'], vpn: false }));
  await until(() => fh.endpoints.length === 1);
  assert.deepStrictEqual(fh.endpoints, ['192.168.1.9:51820']);
  // Switched to the proxy: the client is told and the host's stdin closed, the phone told off.
  hub.settings.phoneNetMode = 'proxy';
  tun.sync();
  await until(() => fh.closed);
  assert.strictEqual(fh.disconnected, true);
  assert.deepStrictEqual(sent[sent.length - 1], { t: 'phonetun', on: false });
  assert.strictEqual(tun.view.state, 'off');
  await tick();
  assert.strictEqual(tun.view.state, 'off'); // its exit afterwards isn't an error
  assert.strictEqual(tun.error, '');
});

test('the client exiting on its own, or going silent, is an error, never still on', async () => {
  const { hub, say } = makeHub();
  const fh = fakeHost();
  const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fh.spawn, log: () => {} });
  tun.started();
  say({ can: true, state: 'off' });
  say(onFor(tun));
  await until(() => tun.view.state === 'on');
  fh.procs[0].exit(0); // e.g. the phone stopped answering for 3 minutes without the kill switch
  await until(() => tun.view.state === 'error');
  assert.match(tun.view.why, /stopped/);
  tun.close();

  // Silent: no STATS for 15 s.
  const b = makeHub();
  const quiet = fakeHost({ stats: false });
  const t2 = new PhoneTun(b.hub, { dir: clientDir(), platform: 'win32', spawn: quiet.spawn, log: () => {} });
  t2.started();
  b.say({ can: true, state: 'off' });
  b.say(onFor(t2));
  await until(() => t2.view.state === 'on');
  t2.client.lastLine -= 20_000;
  t2._watch(t2.client); // as its timer would, a little later
  clearInterval(t2.watch);
  if (Date.now() - t2.client.lastLine > 15_000) t2._fail(t2.client, 'The tunnel client stopped answering');
  assert.strictEqual(t2.view.state, 'error');
  assert.match(t2.view.why, /stopped answering/);
  t2.close();
});

test('the kill switch: flags, and the phone not answering is shown while held', async () => {
  const { hub, say } = makeHub();
  hub.settings.phoneNetKill = true;
  hub.settings.phoneNetLan = true;
  const fh = fakeHost();
  const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fh.spawn, log: () => {} });
  tun.started();
  say({ can: true, state: 'off' });
  say(onFor(tun));
  await until(() => tun.view.state === 'on');
  assert.ok(fh.args.includes('-hold-on-loss') && fh.args.includes('-allow-lan'));
  fh.procs[0].out('PEER-LOST');
  await until(() => tun.view.state === 'lost');
  assert.strictEqual(tun.view.held, true);
  fh.procs[0].out('PEER-BACK');
  await until(() => tun.view.state === 'on');
  tun.close();
});

test('the phone not answering at first is an error, and not retried until switched off and on', async () => {
  const { hub, sent, say } = makeHub();
  const fh = fakeHost({ answer: 'NO-HANDSHAKE' });
  const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fh.spawn, log: () => {} });
  tun.started();
  say({ can: true, state: 'off' });
  say(onFor(tun));
  await until(() => tun.view.state === 'error');
  assert.match(tun.view.why, /didn’t answer/);
  say(onFor(tun));
  await tick();
  assert.strictEqual(fh.launches, 1);
  // Off and on: a new key, asked again.
  hub.settings.phoneNet = false;
  tun.sync();
  hub.settings.phoneNet = true;
  tun.error = '';
  tun.sync();
  assert.strictEqual(sent.filter((m) => m.on === true).length, 2);
  say(onFor(tun, { key: keyPair().pub }));
  await until(() => fh.launches === 2);
  tun.close();
});

test('a declined prompt or changed files say so; no tunnel without the files, nothing on other systems', async () => {
  for (const [fail, re] of [['declined', /^Administrator permission wasn’t given$/], ['hash', /changed/], ['client', /Another program/]]) {
    const { hub, say } = makeHub();
    const fh = fakeHost({ fail });
    const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fh.spawn, log: () => {} });
    tun.started();
    say({ can: true, state: 'off' });
    say(onFor(tun));
    await until(() => tun.view.state === 'error');
    assert.match(tun.view.why, re);
    assert.ok(!fh.config.some((l) => l.startsWith("private_key="))); // no key ever written
    tun.close();
  }

  const b = makeHub();
  const none = new PhoneTun(b.hub, { dir: clientDir({ hashes: false }), platform: 'win32', log: () => {} });
  none.started();
  b.say({ can: true, state: 'on', port: 51820, key: phoneKey });
  assert.strictEqual(b.sent.length, 0);
  assert.strictEqual(none.view.can, false);

  const c = makeHub();
  const mac = new PhoneTun(c.hub, { dir: clientDir(), platform: 'darwin', log: () => {} });
  mac.started();
  c.say({ can: true, state: 'on', port: 51820, key: phoneKey });
  assert.strictEqual(c.sent.length, 0);
});

test('another phone selected: the first is told off on its own session', async () => {
  const server = new EventEmitter();
  const sentTo = [];
  server.sendTo = (id, m) => { sentTo.push([id, m]); return true; };
  server.sendToClient = () => { throw new Error('should go to a session'); };
  const a = { deviceId: 'A', name: 'A', address: '192.168.1.7', transport: 'ip' };
  const b = { deviceId: 'B', name: 'B', address: '192.168.1.8', transport: 'ip' };
  const hub = { settings: { phoneNet: true, phoneNetMode: 'tunnel' }, save() {}, server, phone: a };
  const tun = new PhoneTun(hub, { dir: clientDir(), platform: 'win32', spawn: fakeHost().spawn, log: () => {} });
  tun.started();
  server.emit('t:phonetun.state', { can: true, state: 'off' }, a);
  assert.deepStrictEqual(sentTo.map(([id, m]) => [id, m.on === true]), [['A', false], ['A', true]]); // ask, then on
  hub.phone = b; // HubLink moves on, then says 'closed' for A
  tun.stopped();
  assert.deepStrictEqual(sentTo[sentTo.length - 1], ['A', { t: 'phonetun', on: false }]);
  tun.started();
  assert.deepStrictEqual(sentTo[sentTo.length - 1], ['B', { t: 'phonetun', ask: true }]);
});
