// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The phone's internet for every app on this computer: Phone's internet › All apps (Windows). Where
// phonenet.js's proxy reaches browsers and most apps, this is a full tunnel: TCP and UDP of every
// app, also those that ignore the proxy, go to the connected phone and leave by its mobile data,
// Wi-Fi or VPN (NetBird, WireGuard, a work VPN). The engine is Relay's (native/relaywg, from
// github.com/Mahdi-mortazavi/relay, GPL-3.0): a WireGuard endpoint on the phone (PhoneTun.kt) and
// relaywg-client.exe here, a WinTun adapter with the default route, run as administrator.
//
//   - Only a phone that says it can (phonetun.state {can: true}); settings.hub.phoneNet on and
//     settings.hub.phoneNetMode 'tunnel' (phonenet.js's proxy stays off meanwhile). The switch is
//     per session: phonehub.js turns it off whenever a phone (re)connects or TwinDesk starts, so the
//     tunnel only ever starts from a click.
//   - Keys: a fresh X25519 pair here and one on the phone each time; the public keys travel on the
//     TLS session (no pairing, QR or beacon as in Relay). The phone's answer names the key it
//     answers (for), so a late answer to an earlier request never starts a tunnel.
//   - The client is started by twindesk-tunhost.exe (native/relaywg/tunhost), not from here: it
//     copies relaywg-client.exe and wintun.dll into a fresh folder, checks them against the
//     SHA-256 the build wrote (hashes.json) through handles that keep them unchanged, raises the one
//     UAC prompt, and carries the client's named pipe: open to Administrators and SYSTEM only, and
//     only to the very process it started (GetNamedPipeClientProcessId). The private key goes to
//     the host's stdin, then the pipe: never a file or a command line.
//   - The flags: everything through WinTun, including private ranges (a NetBird or work VPN on the
//     phone routes them); only the phone itself (its WireGuard endpoint and this TwinDesk session)
//     stays on the local network (-exclude-cidrs <phone>/32). Options in the card:
//       Keep local network outside the tunnel (settings.hub.phoneNetLan, off): -allow-lan.
//       Block traffic around the tunnel (phoneNetBlock, on): Relay's WFP leak blocking; off:
//         -block-leaks=false.
//       Kill switch (phoneNetKill, off): -hold-on-loss, nothing leaves while the phone doesn't
//         answer. Not persistent (no -persist-killswitch): the filters go with the client when it's
//         switched off, TwinDesk quits or crashes, so the network always comes back.
//   - The phone not answering: no first handshake in 20 s (the client's NO-HANDSHAKE) is an
//     error; later, without the kill switch, the client gives up after 3 minutes without a
//     handshake and this says so ("this computer uses its own network again"); with it, PEER-LOST:
//     the card says Phone not answering and Windows stays blocked until PEER-BACK or Stop.
//   - The client stopping by itself (the host's EXIT, or its STATS, every second, stopping for 15 s)
//     is shown as an error, never as still on.
//   - Off: DISCONNECT and the host's stdin closed; the client removes its adapter, routes and
//     filters. stdin closes with TwinDesk too (quit, crash), so the tunnel never outlives it.
//   - The adapter keeps one GUID (settings.hub.phoneTunGuid, made once): Windows keeps one network
//     for it instead of "TwinDesk 2", "TwinDesk 3"… (relaywg-client -guid, a TwinDesk addition).
//
// computer -> phone: phonetun {on: true, key} | {on: false} | {ask: true} (say your state again)
// phone -> computer: phonetun.state {can, state: 'off'|'starting'|'on'|'error', why?, port, key, for, addrs: [IPv4], vpn, address, dns, mtu}
// tunhost stdout: TUNHOST LAUNCHED <pid> | CONNECTED | FAIL <why> <text> | EXIT <code>, and the client's
//                 READY | NO-HANDSHAKE | LEAK-PROTECTION-FAILED | STATS rx= tx= | PEER-LOST | PEER-BACK
// tunhost stdin:  IPC config lines, END-CONFIG, then DISCONNECT / ENDPOINT ip:port
//
// Events: 'change' (view).
'use strict';

const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
const { EventEmitter } = require('events');

const P = require('./protocol.js');

const T = { TUN: P.T.PHONETUN, STATE: P.T.PHONETUN_STATE };
const STATES = ['off', 'starting', 'on', 'error'];
const CLIENT_ADDRESS = '10.13.37.2/32'; // Relay's (WgConfig.kt, relaywg.go, relaywg-client -address)
const TUNNEL_DNS = '10.13.37.1';
const CONNECT_MS = 100_000; // the host connects the elevated client (the UAC prompt is in between; it gives up at 90 s)
const READY_MS = 45_000; // … which says READY (it waits 20 s for the handshake itself)
const SILENT_MS = 15_000; // no STATS (one a second) for this long: the client is gone
const STALE_MS = 150_000; // no new bytes in for this long before it stopped: the phone had stopped answering
const STOP_MS = 15_000; // the host gets this long to take the client down before it's killed
const B64_KEY = /^[A-Za-z0-9+/]{43}=$/;
const HEX64 = /^[0-9a-f]{64}$/;
const GUID = /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/;
const str = (v, n = 200) => (typeof v === 'string' ? v.slice(0, n) : '');

// ---- pure parts (shared/test/phonetun.test.js) ----

// A WireGuard key pair, base64 (X25519; WireGuard clamps on use, as Node does).
function keyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  const b64 = (u) => Buffer.from(u, 'base64url').toString('base64');
  return { priv: b64(privateKey.export({ format: 'jwk' }).d), pub: b64(publicKey.export({ format: 'jwk' }).x) };
}

function toHex(b64) {
  if (!B64_KEY.test(b64 || '')) throw new Error('not a WireGuard key');
  const raw = Buffer.from(b64, 'base64');
  if (raw.length !== 32) throw new Error('not a 32-byte WireGuard key');
  return raw.toString('hex');
}

// A GUID for the adapter, as Windows writes them.
function newGuid() {
  const h = crypto.randomBytes(16).toString('hex').toUpperCase();
  return `{${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}}`;
}

// wireguard-go's IPC for the client (Relay's WgClientConfig.ToIpc): everything through the phone.
function ipcConfig({ priv, phoneKey, endpoint }) {
  if (!/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(endpoint || '')) throw new Error('no address for the phone');
  return [
    `private_key=${toHex(priv)}`,
    `public_key=${toHex(phoneKey)}`,
    `endpoint=${endpoint}`,
    'allowed_ip=0.0.0.0/0',
    'persistent_keepalive_interval=25',
  ];
}

// The phone's own addresses that stay on the local network: its WireGuard endpoint and the
// session's address (the same, unless the session is on the cable's 127.0.0.1).
function phoneExclusions(endpoint, sessionAddress) {
  const out = [];
  for (const a of [String(endpoint || '').split(':')[0], String(sessionAddress || '').replace(/^::ffff:/, '')]) {
    if (net.isIPv4(a) && !a.startsWith('127.') && !out.includes(`${a}/32`)) out.push(`${a}/32`);
  }
  return out;
}

// relaywg-client's flags (Relay's WgTunnelSession.Arguments). No spaces in any (tunhost refuses them).
function clientArgs({ address = CLIENT_ADDRESS, dns = TUNNEL_DNS, exclude = [], lan = false, block = true, kill = false, guid = '' }) {
  const a = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(address) ? address : CLIENT_ADDRESS;
  const d = net.isIPv4(dns) ? dns : TUNNEL_DNS;
  const ex = exclude.filter((c) => /^\d{1,3}(\.\d{1,3}){3}\/32$/.test(c));
  const args = ['-name', 'TwinDesk', '-address', a, '-routes', '0.0.0.0/0', '-dns', d, '-emit-stats'];
  if (GUID.test(guid)) args.push('-guid', guid);
  if (ex.length) args.push('-exclude-cidrs', ex.join(','));
  if (lan) args.push('-allow-lan');
  if (!block) args.push('-block-leaks=false');
  if (kill) args.push('-hold-on-loss');
  return args;
}

// One line from the host: {k: 'ready'|'nohandshake'|'unprotected'|'stats'|'lost'|'back'|
// 'launched'|'connected'|'fail'|'exit'|'', rx, tx, why, text, code}.
function parseLine(line) {
  const s = String(line || '').trim();
  if (s === 'READY') return { k: 'ready' };
  if (s === 'NO-HANDSHAKE') return { k: 'nohandshake' };
  if (s === 'LEAK-PROTECTION-FAILED') return { k: 'unprotected' };
  if (s === 'PEER-LOST') return { k: 'lost' };
  if (s === 'PEER-BACK') return { k: 'back' };
  let m = /^STATS rx=(\d+) tx=(\d+)$/.exec(s);
  if (m) return { k: 'stats', rx: Number(m[1]), tx: Number(m[2]) };
  if (/^TUNHOST LAUNCHED \d+$/.test(s)) return { k: 'launched' };
  if (s === 'TUNHOST CONNECTED') return { k: 'connected' };
  m = /^TUNHOST FAIL (\w+) ?(.*)$/.exec(s);
  if (m) return { k: 'fail', why: m[1], text: m[2] };
  m = /^TUNHOST EXIT (\d+)$/.exec(s);
  if (m) return { k: 'exit', code: Number(m[1]) };
  return { k: '' };
}

// What the host's FAIL says, for the card.
function failText(why) {
  return {
    declined: 'Administrator permission wasn’t given',
    hash: 'The tunnel client’s files were changed: TwinDesk won’t run them as administrator',
    missing: 'This TwinDesk has no tunnel client (relaywg-client.exe)',
    timeout: 'The tunnel didn’t start (no answer from relaywg-client)',
    client: 'Another program tried to take the tunnel’s connection: stopped',
    exited: 'The tunnel client stopped (see its message, or Administrator permission)',
  }[why] || 'The tunnel couldn’t start as administrator';
}

// Where the phone's endpoint is: the session's own address (not the cable's 127.0.0.1), else the first it gave.
function pickEndpoint(ctx, phone) {
  const a = ctx && typeof ctx.address === 'string' ? ctx.address.replace(/^::ffff:/, '') : '';
  const ip = a && net.isIPv4(a) && !a.startsWith('127.') ? a : (phone.addrs || [])[0];
  return ip && phone.port ? `${ip}:${phone.port}` : '';
}

// The files beside each other: relaywg-client.exe, wintun.dll and their hashes.json in dir, the host
// one up. Null when any is missing or the hashes aren't hashes.
function clientFiles(dir, host) {
  if (!dir) return null;
  const exe = path.join(dir, 'relaywg-client.exe');
  const dll = path.join(dir, 'wintun.dll');
  const h = host || path.join(dir, '..', 'twindesk-tunhost.exe');
  try {
    if (![exe, dll, h].every((f) => fs.statSync(f).isFile())) return null;
    const j = JSON.parse(fs.readFileSync(path.join(dir, 'hashes.json'), 'utf8'));
    const sExe = String(j['relaywg-client.exe'] || '').toLowerCase();
    const sDll = String(j['wintun.dll'] || '').toLowerCase();
    if (!HEX64.test(sExe) || !HEX64.test(sDll)) return null;
    return { exe, dll, host: h, sExe, sDll };
  } catch {
    return null;
  }
}

function spawnHost(host, args) {
  return spawn(host, args, { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true });
}

// ---- the tunnel ----

class PhoneTun extends EventEmitter {
  // hub: phonehub.js. dir: relaywg-client.exe's folder (wintun.dll, hashes.json beside it); host:
  // twindesk-tunhost.exe (default: one folder up). spawn(host, args): a child with stdin/stdout.
  constructor(hub, { dir = '', host = '', spawn: sp = spawnHost, platform = process.platform, log = (s) => console.log(`[phonetun] ${s}`) } = {}) {
    super();
    Object.assign(this, { hub, dir, hostExe: host, spawnHost: sp, platform, log });
    this.can = false;
    this.phone = { state: 'off', why: '', port: 0, key: '', for: '', addrs: [], vpn: false, address: CLIENT_ADDRESS, dns: TUNNEL_DNS };
    this.keys = null; // {priv, pub} while it's asked for
    this.sent = null; // the phone's session it was asked on (its ctx), so the right one is told off
    this.client = null; // {proc, ready, endpoint, phoneKey, kill, lastLine, lastRx, rxAt}
    this.failedKey = ''; // the phone's key a start failed with: no new prompt until it's switched off and on
    this.error = '';
    this.unprotected = false;
    this.lost = false;
    this.stats = { rx: 0, tx: 0 };
    this.watch = null;
    const on = (t, fn) => hub.server.on(`t:${t}`, (m, ctx) => ctx === hub.phone && fn(m));
    on(T.STATE, (m) => this._state(m));
  }

  get files() {
    return this.platform === 'win32' ? clientFiles(this.dir, this.hostExe) : null;
  }

  get available() {
    return !!this.files;
  }

  get enabled() {
    const s = this.hub.settings;
    return s.phoneNet === true && s.phoneNetMode === 'tunnel';
  }

  get opts() {
    const s = this.hub.settings;
    return { lan: s.phoneNetLan === true, block: s.phoneNetBlock !== false, kill: s.phoneNetKill === true };
  }

  _send(ctx, m) {
    const srv = this.hub.server;
    if (ctx && ctx.deviceId && typeof srv.sendTo === 'function') return srv.sendTo(ctx.deviceId, m);
    if (!ctx || ctx === this.hub.phone) return srv.sendToClient(m);
    return false;
  }

  // ---- the session ----

  started() {
    this.can = false;
    this.failedKey = '';
    this.phone = { state: 'off', why: '', port: 0, key: '', for: '', addrs: [], vpn: false, address: CLIENT_ADDRESS, dns: TUNNEL_DNS };
    this.error = '';
    // A phone that was already connected (another one selected before) said its state to nobody:
    // ask it again (an older phone without "ask" takes it as off, which it is for this computer).
    if (this.platform === 'win32' && this.hub.phone) this._send(this.hub.phone, { t: T.TUN, ask: true });
    this.emit('change');
  }

  stopped() {
    this.can = false;
    this._stop('session ended');
    this.emit('change');
  }

  _state(m) {
    const was = this.can;
    this.can = m.can === true;
    const key = str(m.key, 64);
    this.phone = {
      state: STATES.includes(m.state) ? m.state : 'off', why: str(m.why),
      port: Number.isInteger(m.port) && m.port > 0 && m.port < 65536 ? m.port : 0,
      key: B64_KEY.test(key) ? key : '', for: str(m.for, 64),
      addrs: Array.isArray(m.addrs) ? m.addrs.filter((a) => typeof a === 'string' && net.isIPv4(a)).slice(0, 8) : [],
      vpn: m.vpn === true,
      address: typeof m.address === 'string' ? m.address.slice(0, 20) : CLIENT_ADDRESS,
      dns: typeof m.dns === 'string' && net.isIPv4(m.dns) ? m.dns : TUNNEL_DNS,
    };
    if (this.can && !was) this.log('the phone can tunnel its internet');
    this.sync();
    this.emit('change');
  }

  // The phone's answer is to this very request: on with the key it was asked with (a phone that
  // doesn't say which key it answers is taken at its word).
  get _answered() {
    const ph = this.phone;
    return ph.state === 'on' && !!ph.key && !!ph.port && !!this.keys && (!ph.for || ph.for === this.keys.pub);
  }

  sync() {
    const ctx = this.hub.phone;
    const want = !!(this.enabled && ctx && this.can && this.available);
    if (!want) {
      if (this.sent || this.client) this._stop(this.enabled ? 'the phone went' : 'switched off');
      if (this.enabled && ctx && this.can && !this.available) this._err('This TwinDesk has no tunnel client (relaywg-client.exe)');
      return;
    }
    if (ctx.transport === 'ble') return this._err('The phone is connected through Bluetooth: its internet needs the same Wi-Fi or its hotspot');
    if (this.sent && this.sent !== ctx && !(this.sent.deviceId && this.sent.deviceId === ctx.deviceId)) this._stop('another phone'); // the selected phone changed under it
    if (!this.sent) {
      this.keys = keyPair();
      this.sent = ctx;
      this.failedKey = '';
      this.error = '';
      this._send(ctx, { t: T.TUN, on: true, key: this.keys.pub });
      this.log(`asked ${ctx.name || 'the phone'} for a tunnel`);
    }
    const ph = this.phone;
    if (this._answered && !this.client && ph.key !== this.failedKey && !this.error) {
      try {
        this._start();
      } catch (e) {
        this.failedKey = ph.key;
        this._closeClient();
        this._err(e.message);
      }
    } else if (this.client && this.client.ready && ph.state === 'on') {
      const ep = pickEndpoint(ctx, ph);
      if (ep && ep !== this.client.endpoint) { // the phone moved (another Wi-Fi address): the tunnel follows
        this.client.endpoint = ep;
        this._write(this.client, `ENDPOINT ${ep}`);
      }
    }
  }

  _err(e) {
    if (this.error === e) return;
    this.error = e;
    if (e) this.log(e);
    this.emit('change');
  }

  _write(c, line) {
    try { if (c.proc.stdin.writable) c.proc.stdin.write(line + '\n'); } catch {}
  }

  _start() {
    const ph = this.phone;
    const f = this.files;
    if (!f) throw new Error('This TwinDesk has no tunnel client (relaywg-client.exe)');
    const ctx = this.hub.phone;
    const endpoint = pickEndpoint(ctx, ph);
    const config = ipcConfig({ priv: this.keys.priv, phoneKey: ph.key, endpoint });
    const s = this.hub.settings;
    if (!GUID.test(s.phoneTunGuid || '')) { s.phoneTunGuid = newGuid(); this.hub.save(); }
    const args = clientArgs({ address: ph.address, dns: ph.dns, exclude: phoneExclusions(endpoint, ctx && ctx.address), guid: s.phoneTunGuid, ...this.opts });
    const proc = this.spawnHost(f.host, [f.exe, f.dll, f.sExe, f.sDll, ...args]);
    const c = { proc, ready: false, endpoint, phoneKey: ph.key, kill: this.opts.kill, lastLine: Date.now(), lastRx: 0, rxAt: Date.now(), timer: null, config };
    this.client = c;
    this.error = '';
    this.unprotected = false;
    this.lost = false;
    this.stats = { rx: 0, tx: 0 };
    this.log('starting the tunnel (administrator)');
    c.timer = setTimeout(() => this._fail(c, 'The tunnel didn’t start (no answer from relaywg-client)'), CONNECT_MS);
    proc.on('error', (e) => { this.log(`tunhost: ${e.code || e.message}`); this._fail(c, 'The tunnel host didn’t start'); });
    if (proc.stdin) proc.stdin.on('error', () => {});
    let buf = '';
    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', (d) => {
      buf += d;
      let n;
      while ((n = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, n);
        buf = buf.slice(n + 1);
        this._line(c, parseLine(line));
      }
      if (buf.length > 4096) buf = '';
    });
    proc.on('exit', () => this._exited(c));
    this.emit('change');
  }

  _line(c, p) {
    if (this.client !== c) return;
    c.lastLine = Date.now();
    switch (p.k) {
      case 'connected': // only the client it started, verified: now the configuration (and its key)
        for (const l of c.config) this._write(c, l);
        this._write(c, 'END-CONFIG');
        c.config = null;
        clearTimeout(c.timer);
        c.timer = setTimeout(() => this._fail(c, 'The tunnel didn’t come up in time'), READY_MS);
        return;
      case 'fail':
        this.log(`tunhost: ${p.why} ${p.text}`);
        return this._fail(c, failText(p.why));
      case 'ready':
        c.ready = true;
        clearTimeout(c.timer);
        c.rxAt = Date.now();
        this._watch(c);
        this.log(`tunnel up through the phone (${c.endpoint})`);
        break;
      case 'nohandshake':
        return this._fail(c, 'The phone didn’t answer the tunnel: same Wi-Fi or its hotspot? A VPN on the phone may block replies to this computer');
      case 'unprotected':
        this.unprotected = true;
        break;
      case 'stats':
        if (p.rx !== c.lastRx) { c.lastRx = p.rx; c.rxAt = Date.now(); }
        if (p.rx === this.stats.rx && p.tx === this.stats.tx) return;
        this.stats = { rx: p.rx, tx: p.tx };
        break;
      case 'lost':
      case 'back':
        this.lost = p.k === 'lost';
        this.log(this.lost ? 'the phone stopped answering' + (c.kill ? ' (kill switch: everything held)' : '') : 'the phone answers again');
        break;
      case 'exit':
        return this._exited(c);
      default:
        return;
    }
    this.emit('change');
  }

  // While up: the client's STATS stopping means it's gone, whatever the pipe said.
  _watch(c) {
    clearInterval(this.watch);
    this.watch = setInterval(() => {
      if (this.client !== c) return clearInterval(this.watch);
      if (Date.now() - c.lastLine > SILENT_MS) this._fail(c, 'The tunnel client stopped answering');
    }, 3000);
    if (this.watch.unref) this.watch.unref();
  }

  // The host or the client ended without being asked to.
  _exited(c) {
    if (this.client !== c) return;
    if (!c.ready) return this._fail(c, 'The tunnel client stopped (see its message, or Administrator permission)');
    const stale = this.lost || Date.now() - c.rxAt > STALE_MS;
    this._fail(c, stale ? 'The phone stopped answering: this computer uses its own network again' : 'The tunnel stopped');
  }

  _fail(c, msg) {
    if (this.client !== c) return;
    this.failedKey = c.phoneKey;
    this._closeClient();
    this._err(msg);
  }

  _closeClient() {
    const c = this.client;
    this.client = null;
    clearInterval(this.watch);
    this.watch = null;
    this.lost = false;
    if (!c) return;
    clearTimeout(c.timer);
    if (c.proc.exitCode !== null || c.proc.killed) return;
    this._write(c, 'DISCONNECT');
    try { c.proc.stdin.end(); } catch {} // the pipe closing is what tears the client down (adapter, routes, filters)
    const t = setTimeout(() => { try { c.proc.kill(); } catch {} }, STOP_MS);
    if (t.unref) t.unref();
    c.proc.once('exit', () => clearTimeout(t));
  }

  // ---- off ----

  _stop(why) {
    if (this.sent) this._send(this.sent, { t: T.TUN, on: false });
    if (this.sent || this.client) this.log(`stopped: ${why} (${Math.round(this.stats.rx / 1e6)} MB down, ${Math.round(this.stats.tx / 1e6)} MB up)`);
    this.sent = null;
    this.keys = null;
    this._closeClient();
  }

  close() {
    this._stop('closing');
  }

  get view() {
    const ph = this.phone;
    const c = this.client;
    const up = !!(c && c.ready);
    const o = this.opts;
    return {
      can: this.can && this.available, phoneCan: this.can, available: this.available, on: this.enabled,
      // 'off' | 'starting' | 'on' | 'lost' (the phone not answering) | 'error'
      state: !this.enabled || !this.can ? 'off' : this.error || ph.state === 'error' ? 'error' : up ? (this.lost ? 'lost' : 'on') : 'starting',
      why: ph.state === 'error' ? ph.why : this.error,
      vpn: ph.vpn, down: this.stats.rx, up: this.stats.tx, unprotected: this.unprotected, lost: this.lost,
      phone: (c ? c.endpoint : pickEndpoint(this.hub.phone, { ...ph, port: ph.port || 1 })).split(':')[0] || '',
      lan: o.lan, block: o.block, kill: o.kill, held: up && this.lost && !!(c && c.kill),
    };
  }
}

module.exports = { PhoneTun, keyPair, toHex, newGuid, ipcConfig, clientArgs, phoneExclusions, parseLine, failText, pickEndpoint, clientFiles, T };
