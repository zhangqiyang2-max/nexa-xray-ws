'use strict';
// Node entry for NexaCloud: no Docker image needed in the repo.
// Downloads Xray (linux amd64) at runtime, generates a VLESS config
// from the UUID / WS_PATH environment variables (with a build-time
// runtime-env.json fallback inside the image), listens on PORT,
// proxies XHTTP + WebSocket traffic to Xray and serves a camouflage page.
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const os = require('os');
const net = require('net');
const zlib = require('zlib');
const { spawn } = require('child_process');

const PORT = parseInt(process.env.PORT || '8080', 10);
let runtimeEnv = {};
try { runtimeEnv = JSON.parse(fs.readFileSync(path.join(__dirname, 'runtime-env.json'), 'utf8')); } catch (e) { /* env only */ }
const UUID = (process.env.UUID || runtimeEnv.UUID || '').trim();
let WS_PATH = (process.env.WS_PATH || runtimeEnv.WS_PATH || '/ws').trim();
if (!WS_PATH.startsWith('/')) WS_PATH = '/' + WS_PATH;
if (WS_PATH.length > 1) WS_PATH = WS_PATH.replace(/\/+$/, '');
const XHTTP_PORT = 10000;
const WS_PORT = 10001;
let xrayReady = false;
let xrayProc = null;
let shuttingDown = false;

let camouflage = '<!doctype html><html lang="en"><head><meta charset="utf-8">'
  + '<title>Notes</title></head><body><h1>Notes</h1><p>Nothing here yet.</p></body></html>';
try {
  camouflage = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
} catch (e) { /* use fallback page */ }

function pathnameOf(url) {
  try { return new URL(url, 'http://localhost').pathname; } catch (e) { return '/'; }
}
function isProxyPath(url) {
  const p = pathnameOf(url);
  return p === WS_PATH || p.startsWith(WS_PATH + '/');
}

function download(url, redirects) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'nexa-xray-ws-node' } }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        if ((redirects || 0) >= 6) return reject(new Error('too many redirects'));
        return resolve(download(new URL(res.headers.location, url).toString(), (redirects || 0) + 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error('download failed: HTTP ' + res.statusCode));
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.setTimeout(120000, () => req.destroy(new Error('download timeout')));
    req.on('error', reject);
  });
}

// Minimal zip reader: extract the single "xray" entry (stored or deflated).
function extractXray(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('zip: end of central directory not found');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('zip: bad central directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    if (name === 'xray' || name.endsWith('/xray')) {
      if (buf.readUInt32LE(localOff) !== 0x04034b50) throw new Error('zip: bad local header');
      const lNameLen = buf.readUInt16LE(localOff + 26);
      const lExtraLen = buf.readUInt16LE(localOff + 28);
      const dataStart = localOff + 30 + lNameLen + lExtraLen;
      const comp = buf.subarray(dataStart, dataStart + compSize);
      if (method === 0) return Buffer.from(comp);
      if (method === 8) return zlib.inflateRawSync(comp);
      throw new Error('zip: unsupported method ' + method);
    }
    off += 46 + nameLen + extraLen + commentLen;
  }
  throw new Error('zip: xray entry not found');
}

function buildConfig() {
  const client = { id: UUID, level: 0 };
  const sniffing = { enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true };
  return {
    log: { loglevel: 'warning' },
    dns: { servers: ['1.1.1.1', '8.8.8.8', 'localhost'] },
    inbounds: [
      {
        tag: 'vless-xhttp', listen: '127.0.0.1', port: XHTTP_PORT, protocol: 'vless',
        settings: { clients: [client], decryption: 'none' },
        streamSettings: {
          network: 'xhttp', security: 'none',
          xhttpSettings: { path: WS_PATH, mode: 'packet-up' }
        },
        sniffing
      },
      {
        tag: 'vless-ws', listen: '127.0.0.1', port: WS_PORT, protocol: 'vless',
        settings: { clients: [client], decryption: 'none' },
        streamSettings: {
          network: 'ws', security: 'none',
          wsSettings: { path: WS_PATH }
        },
        sniffing
      }
    ],
    outbounds: [
      { tag: 'direct', protocol: 'freedom', settings: { domainStrategy: 'UseIP' } },
      { tag: 'blocked', protocol: 'blackhole', settings: {} }
    ],
    routing: {
      domainStrategy: 'IPIfNonMatch',
      rules: [{ type: 'field', ip: ['geoip:private'], outboundTag: 'blocked' }]
    }
  };
}

function waitForPort(port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve) => {
    const attempt = () => {
      const sock = net.connect(port, '127.0.0.1');
      sock.once('connect', () => { sock.destroy(); resolve(true); });
      sock.once('error', () => {
        sock.destroy();
        if (Date.now() > deadline) resolve(false);
        else setTimeout(attempt, 250);
      });
    };
    attempt();
  });
}

async function startXray() {
  if (shuttingDown || xrayProc) return;
  try {
    const dir = path.join(os.tmpdir(), 'nexa-xray');
    fs.mkdirSync(dir, { recursive: true });
    const bin = path.join(dir, 'xray');
    if (!fs.existsSync(bin) || fs.statSync(bin).size === 0) {
      const asset = process.arch === 'arm64' ? 'Xray-linux-arm64-v8a.zip' : 'Xray-linux-64.zip';
      const url = process.env.XRAY_URL
        || 'https://github.com/XTLS/Xray-core/releases/latest/download/' + asset;
      console.log('downloading xray (' + process.arch + ') ...');
      const zip = await download(url, 0);
      fs.writeFileSync(bin, extractXray(zip), { mode: 0o755 });
      fs.chmodSync(bin, 0o755);
      console.log('xray downloaded: ' + fs.statSync(bin).size + ' bytes');
    }
    const cfgPath = path.join(dir, 'config.json');
    fs.writeFileSync(cfgPath, JSON.stringify(buildConfig(), null, 2), { mode: 0o600 });
    xrayProc = spawn(bin, ['run', '-config', cfgPath], { stdio: ['ignore', 'pipe', 'pipe'] });
    xrayProc.stdout.on('data', (d) => process.stdout.write('[xray] ' + d));
    xrayProc.stderr.on('data', (d) => process.stderr.write('[xray] ' + d));
    xrayProc.on('error', (err) => console.error('xray spawn error:', err.message));
    xrayProc.on('exit', (code, signal) => {
      console.error('xray exited code=' + code + ' signal=' + signal);
      xrayReady = false;
      xrayProc = null;
      if (!shuttingDown) setTimeout(startXray, 3000);
    });
    xrayReady = await waitForPort(XHTTP_PORT, 30000);
    console.log('xray ready=' + xrayReady);
  } catch (err) {
    console.error('xray start failed:', err.message);
    xrayReady = false;
    xrayProc = null;
    if (!shuttingDown) setTimeout(startXray, 10000);
  }
}

function proxyHttp(req, res) {
  const upstream = http.request({
    host: '127.0.0.1', port: XHTTP_PORT,
    method: req.method, path: req.url, headers: req.headers
  }, (up) => {
    res.writeHead(up.statusCode || 502, up.headers);
    up.pipe(res);
  });
  upstream.setTimeout(0);
  upstream.on('error', (err) => {
    console.error('xhttp proxy error:', err.message);
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
    res.end('Bad Gateway');
  });
  req.on('aborted', () => upstream.destroy());
  req.pipe(upstream);
}

function proxyUpgrade(req, socket, head) {
  if (!isProxyPath(req.url)) {
    socket.end('HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n'
      + 'Content-Length: ' + Buffer.byteLength(camouflage) + '\r\nConnection: close\r\n\r\n'
      + camouflage);
    return;
  }
  const upstream = net.connect(WS_PORT, '127.0.0.1', () => {
    let raw = req.method + ' ' + req.url + ' HTTP/' + req.httpVersion + '\r\n';
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      raw += req.rawHeaders[i] + ': ' + req.rawHeaders[i + 1] + '\r\n';
    }
    raw += '\r\n';
    upstream.write(raw);
    if (head && head.length) upstream.write(head);
    socket.pipe(upstream);
    upstream.pipe(socket);
  });
  upstream.on('error', () => socket.destroy());
  socket.on('error', () => upstream.destroy());
}

const server = http.createServer((req, res) => {
  const p = pathnameOf(req.url);
  if (p === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, xray: xrayReady }));
    return;
  }
  if (isProxyPath(req.url)) return proxyHttp(req, res);
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  if (req.method === 'HEAD') return res.end();
  res.end(camouflage);
});
server.on('upgrade', proxyUpgrade);
server.requestTimeout = 0;
server.headersTimeout = 120000;
server.keepAliveTimeout = 75000;
server.listen(PORT, '0.0.0.0', () => {
  console.log('listening on port ' + PORT);
  if (!/^[0-9a-fA-F-]{36}$/.test(UUID)) {
    console.error('UUID env missing/invalid; xray not started, serving camouflage only');
    return;
  }
  startXray();
});

function shutdown() {
  shuttingDown = true;
  if (xrayProc) xrayProc.kill('SIGTERM');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
