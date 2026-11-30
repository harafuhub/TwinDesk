// TwinDesk — Copyright (C) 2026 inukaasith. GPL-3.0, see LICENSE.
// The phone's internet for every app on this computer: Phone's internet › All apps (Windows). Where
// phonenet.js's proxy reaches browsers and most apps, this is a full tunnel: TCP and UDP of every
// app, also those that ignore the proxy, go to the connected phone and leave by its mobile data,
// Wi-Fi or VPN (NetBird, WireGuard, a work VPN). The engine is Relay's (native/relaywg, from
// github.com/Mahdi-mortazavi/relay, GPL-3.0): a WireGuard endpoint on the phone (PhoneTun.kt) and
// relaywg-client.exe here, a WinTun adapter with the default route, run as administrator.
//
//   - Only a phone that says it can (phonetun.state {can: true}); settings.hub.phoneNet on and
//     settings.hub.phoneNetMode 'tunnel' (phonenet.js's proxy stays off meanwhile).
//   - Keys: a fresh X25519 pair here and one on the phone each time; the public keys travel on the
//     TLS session (no pairing, QR or beacon as in Relay); the private key here goes to the client
//     over its named pipe only, never a file or a command line (as Relay's ElevatedTunnelHost).
//   - The client: one UAC prompt (Start-Process -Verb RunAs), -allow-lan so this session and the
//     phone's own address stay on the LAN, DNS 10.13.37.1 (the phone answers from its resolver),
//     leak blocking on (Relay's default), -emit-stats for the traffic shown.
//   - Off: DISCONNECT and the pipe closed; the client removes its adapter, routes and filters. The
//     pipe closes with TwinDesk too (quit, crash), so the tunnel never outlives it.
//
// computer -> phone: phonetun {on: true, key} | {on: false}
// phone -> computer: phonetun.state {can, state: 'off'|'starting'|'on'|'error', why?, port, key, addrs: [IPv4], vpn, address, dns, mtu}
// computer <-> relaywg-client (pipe): IPC config lines, END-CONFIG, then DISCONNECT / ENDPOINT ip:port;
//                                     back READY | NO-HANDSHAKE | LEAK-PROTECTION-FAILED | STATS rx= tx= | PEER-LOST | PEER-BACK
//
// Events: 'change' (view).
'use strict';

const net = require('net');
const fs = require('fs');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { EventEmitter } = require('events');

const P = require('./protocol.js');

const T = { TUN: P.T.PHONETUN, STATE: P.T.PHONETUN_STATE };
const STATES = ['off', 'starting', 'on', 'error'];
const CLIENT_ADDRESS = '10.13.37.2/32'; // Relay's (WgConfig.kt, relaywg.go, relaywg-client -address)
const TUNNEL_DNS = '10.13.37.1';
const CONNECT_MS = 60_000; // the elevated client opens the pipe (the UAC prompt is in between)
const READY_MS = 45_000; // … and says READY (it waits 20 s for the handshake itself)
const B64_KEY = /^[A-Za-z0-9+/]{43}=$/;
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

// relaywg-client's flags (Relay's WgTunnelSession.Arguments). No spaces in any (Start-Process joins them).
function clientArgs({ address = CLIENT_ADDRESS, dns = TUNNEL_DNS, pipe }) {
  const a = /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(address) ? address : CLIENT_ADDRESS;
  const d = net.isIPv4(dns) ? dns : TUNNEL_DNS;
  if (!/^[A-Za-z0-9-]{8,80}$/.test(pipe || '')) throw new Error('bad pipe name');
  return ['-name', 'TwinDesk', '-address', a, '-routes', '0.0.0.0/0', '-dns', d, '-allow-lan', '-emit-stats', '-config-pipe', pipe];
}

// One line from the client: {k: 'ready'|'nohandshake'|'unprotected'|'stats'|'lost'|'back'|'', rx, tx}.
function parseLine(line) {
  const s = String(line || '').trim();
  if (s === 'READY') return { k: 'ready' };
  if (s === 'NO-HANDSHAKE') return { k: 'nohandshake' };
  if (s === 'LEAK-PROTECTION-FAILED') return { k: 'unprotected' };
  if (s === 'PEER-LOST') return { k: 'lost' };
  if (s === 'PEER-BACK') return { k: 'back' };
  const m = /^STATS rx=(\d+) tx=(\d+)$/.exec(s);
  if (m) return { k: 'stats', rx: Number(m[1]), tx: Number(m[2]) };
  return { k: '' };
}

// Where the phone's endpoint is: the session's own address (not the cable's 127.0.0.1), else the first it gave.
function pickEndpoint(ctx, phone) {
  const a = ctx && typeof ctx.address === 'string' ? ctx.address.replace(/^::ffff:/, '') : '';
  const ip = a && net.isIPv4(a) && !a.startsWith('127.') ? a : (phone.addrs || [])[0];
  return ip && phone.port ? `${ip}:${phone.port}` : '';
}

// The UAC prompt for this one process (ShellExecute "runas", through PowerShell's Start-Process).
// Resolves when it was started; rejects when the prompt was declined or it couldn't start.
function elevate(exe, args) {
  const q = (s) => `'${String(s).replace(/'/g, "''")}'`;
  const cmd = `Start-Process -FilePath ${q(exe)} -ArgumentList ${args.map(q).join(',')} -Verb RunAs -WindowStyle Hidden`;
  return new Promise((resolve, reject) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', cmd], { windowsHide: true, timeout: 120_000 }, (e, out, err) => {
      if (!e) return resolve();
      reject(new Error(/cancel/i.test(String(err)) || e.code === 1 ? 'Administrator permission wasn’t given' : 'The tunnel couldn’t start as administrator'));
    });
  });
}

// ---- the tunnel ----

class PhoneTun extends EventEmitter {
  // hub: phonehub.js. exe: relaywg-client.exe (wintun.dll beside it). launch(exe, args): elevate().
  constructor(hub, { exe = '', launch = elevate, platform = process.platform, pipeDir = '\\\\.\\pipe\\', log = (s) => console.log(`[phonetun] ${s}`) } = {}) {
    super();
    Object.assign(this, { hub, exe, launch, platform, pipeDir, log });
    this.can = false;
    this.phone = { state: 'off', why: '', port: 0, key: '', addrs: [], vpn: false, address: CLIENT_ADDRESS, dns: TUNNEL_DNS };
    this.keys = null; // {priv, pub} while it's asked for
    this.sent = false;
    this.client = null; // {sock, server, ready, endpoint}
    this.failedKey = ''; // the phone's key a start failed with: no new prompt until it's switched off and on
    this.error = '';
    this.unprotected = false;
    this.lost = false;
    this.stats = { rx: 0, tx: 0 };
    const on = (t, fn) => hub.server.on(`t:${t}`, (m, ctx) => ctx === hub.phone && fn(m));
    on(T.STATE, (m) => this._state(m));
  }

  get available() {
    return this.platform === 'win32' && !!this.exe && fs.existsSync(this.exe);
  }

  get enabled() {
    const s = this.hub.settings;
    return s.phoneNet === true && s.phoneNetMode === 'tunnel';
  }

  // ---- the session ----

  started() {
    this.can = false;
    this.sent = false;
    this.failedKey = '';
    this.phone = { state: 'off', why: '', port: 0, key: '', addrs: [], vpn: false, address: CLIENT_ADDRESS, dns: TUNNEL_DNS };
    this.error = '';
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
      key: B64_KEY.test(key) ? key : '',
      addrs: Array.isArray(m.addrs) ? m.addrs.filter((a) => typeof a === 'string' && net.isIPv4(a)).slice(0, 8) : [],
      vpn: m.vpn === true,
      address: typeof m.address === 'string' ? m.address.slice(0, 20) : CLIENT_ADDRESS,
      dns: typeof m.dns === 'string' && net.isIPv4(m.dns) ? m.dns : TUNNEL_DNS,
    };
    if (this.can && !was) this.log('the phone can tunnel its internet');
    this.sync();
    this.emit('change');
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
    if (!this.sent) {
      this.keys = keyPair();
      this.sent = true;
      this.failedKey = '';
      this.error = '';
      this.hub.server.sendToClient({ t: T.TUN, on: true, key: this.keys.pub });
      this.log(`asked ${ctx.name || 'the phone'} for a tunnel`);
    }
    const ph = this.phone;
    if (ph.state === 'on' && ph.key && ph.port && !this.client && ph.key !== this.failedKey) {
      const p = this._start();
      const mine = this.client; // set before _start's first await
      p.catch((e) => {
        if (this.client !== mine) return; // switched off or restarted meanwhile
        this.failedKey = ph.key;
        this._closeClient();
        this._err(e.message);
      });
    } else if (this.client && this.client.ready && ph.state === 'on') {
      const ep = pickEndpoint(ctx, ph);
      if (ep && ep !== this.client.endpoint) { // the phone moved (another Wi-Fi address): the tunnel follows
        this.client.endpoint = ep;
        this.client.sock.write(`ENDPOINT ${ep}\n`);
      }
    }
  }

  _err(e) {
    if (this.error === e) return;
    this.error = e;
    if (e) this.log(e);
    this.emit('change');
  }

  async _start() {
    const ph = this.phone;
    const endpoint = pickEndpoint(this.hub.phone, ph);
    const config = ipcConfig({ priv: this.keys.priv, phoneKey: ph.key, endpoint });
    const pipe = 'twindesk-wg-' + crypto.randomBytes(16).toString('hex');
    const client = { sock: null, server: null, ready: false, endpoint, phoneKey: ph.key };
    this.client = client;
    this.error = '';
    this.unprotected = false;
    this.lost = false;
    this.stats = { rx: 0, tx: 0 };
    this.emit('change');
    // The pipe first, then the prompt: only its name is on the command line.
    const sock = await new Promise((resolve, reject) => {
      const server = net.createServer();
      client.server = server;
      let done = false;
      const timer = setTimeout(() => finish(new Error('The tunnel didn’t start (no answer from relaywg-client)')), CONNECT_MS);
      const finish = (e, s) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        server.close();
        client.server = null;
        if (e) { if (s) s.destroy(); reject(e); } else resolve(s);
      };
      server.on('connection', (s) => finish(null, s)); // the one connection; closed to others right away
      server.on('error', (e) => finish(e));
      server.listen(this.pipeDir + pipe, () => {
        this.log('starting the tunnel (administrator)');
        this.launch(this.exe, clientArgs({ address: ph.address, dns: ph.dns, pipe })).catch((e) => finish(e));
      });
    });
    if (this.client !== client) { sock.destroy(); return; } // switched off meanwhile
    client.sock = sock;
    sock.setEncoding('utf8');
    sock.on('error', () => {});
    let buf = '';
    let readyTimer = null;
    await new Promise((resolve, reject) => {
      readyTimer = setTimeout(() => reject(new Error('The tunnel didn’t come up in time')), READY_MS);
      sock.on('data', (d) => {
        buf += d;
        let n;
        while ((n = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, n);
          buf = buf.slice(n + 1);
          this._line(client, parseLine(line), resolve, reject);
        }
        if (buf.length > 4096) buf = '';
      });
      sock.on('close', () => {
        if (!client.ready) return reject(new Error('The tunnel client stopped (see its message, or Administrator permission)'));
        if (this.client === client) {
          this.client = null;
          this.failedKey = client.phoneKey;
          this._err('The tunnel stopped');
        }
      });
      for (const l of config) sock.write(l + '\n');
      sock.write('END-CONFIG\n');
    }).finally(() => clearTimeout(readyTimer));
  }

  _line(client, p, resolve, reject) {
    if (p.k === 'ready') {
      client.ready = true;
      this.log(`tunnel up through the phone (${client.endpoint})`);
      resolve();
    } else if (p.k === 'nohandshake') {
      reject(new Error('The phone didn’t answer the tunnel: same Wi-Fi or its hotspot? A VPN on the phone may block replies to this computer'));
    } else if (p.k === 'unprotected') {
      this.unprotected = true;
    } else if (p.k === 'stats') {
      this.stats = { rx: p.rx, tx: p.tx };
    } else if (p.k === 'lost' || p.k === 'back') {
      this.lost = p.k === 'lost';
    } else return;
    this.emit('change');
  }

  _closeClient() {
    const c = this.client;
    this.client = null;
    if (!c) return;
    if (c.server) try { c.server.close(); } catch {}
    if (c.sock && !c.sock.destroyed) {
      try { c.sock.write('DISCONNECT\n'); } catch {}
      c.sock.end(); // closing the pipe is what tears the client down (adapter, routes, filters)
    }
  }

  // ---- off ----

  _stop(why) {
    if (this.sent && this.hub.phone) this.hub.server.sendToClient({ t: T.TUN, on: false });
    if (this.sent || this.client) this.log(`stopped: ${why} (${Math.round(this.stats.rx / 1e6)} MB down, ${Math.round(this.stats.tx / 1e6)} MB up)`);
    this.sent = false;
    this.keys = null;
    this._closeClient();
  }

  close() {
    this._stop('closing');
  }

  get view() {
    const ph = this.phone;
    const up = !!(this.client && this.client.ready);
    return {
      can: this.can && this.available, phoneCan: this.can, available: this.available, on: this.enabled,
      // 'off' | 'starting' | 'on' | 'error'
      state: !this.enabled || !this.can ? 'off' : this.error || ph.state === 'error' ? 'error' : up ? 'on' : 'starting',
      why: ph.state === 'error' ? ph.why : this.error,
      vpn: ph.vpn, down: this.stats.rx, up: this.stats.tx, unprotected: this.unprotected, lost: this.lost,
    };
  }
}

module.exports = { PhoneTun, keyPair, toHex, ipcConfig, clientArgs, parseLine, pickEndpoint, elevate, T };
