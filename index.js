// Relay entry: VLESS-over-WebSocket -> upstream HTTPS CONNECT proxy.
// Zero npm dependencies (WebSocket framing implemented directly).
// Config: CONFIG_URL env (remote JSON, refreshed every 5 min) or local lines.json.
// Line format: {"lines": {"jp": {"uuid": "...", "path": "/ws-jp",
//   "upstream_host": "proxy.example", "upstream_port": 443, "upstream_tls": true}}}

const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const CONFIG_URL = process.env.CONFIG_URL || '';
const LINES_FILE = process.env.LINES_FILE || path.join(__dirname, 'lines.json');

let lines = {}; // path -> {uuidBytes, upstreamHost, upstreamPort, upstreamTls}

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

function applyConfig(cfg) {
  const next = {};
  for (const [id, line] of Object.entries(cfg.lines || {})) {
    const uuidBytes = uuidToBytes(line.uuid || '');
    if (!uuidBytes || !line.path || !line.upstream_host) continue;
    next[line.path] = {
      id,
      uuidBytes,
      upstreamHost: line.upstream_host,
      upstreamPort: line.upstream_port || 443,
      upstreamTls: line.upstream_tls !== false,
    };
  }
  lines = next;
  console.log(`config loaded: ${Object.keys(lines).length} line(s)`);
}

function loadLocalConfig() {
  try {
    applyConfig(JSON.parse(fs.readFileSync(LINES_FILE, 'utf8')));
  } catch (e) {
    console.log('no local lines.json yet:', e.message);
  }
}

function fetchRemoteConfig() {
  https.get(CONFIG_URL, (res) => {
    let body = '';
    res.on('data', (c) => (body += c));
    res.on('end', () => {
      try { applyConfig(JSON.parse(body)); }
      catch (e) { console.log('config parse failed:', e.message); }
    });
  }).on('error', (e) => console.log('config fetch failed:', e.message));
}

if (process.env.LINES_JSON) {
  try { applyConfig(JSON.parse(process.env.LINES_JSON)); }
  catch (e) { console.log('LINES_JSON parse failed:', e.message); }
} else if (CONFIG_URL) {
  fetchRemoteConfig();
  setInterval(fetchRemoteConfig, 5 * 60 * 1000);
} else {
  loadLocalConfig();
}

// ---------- WebSocket framing (server side) ----------

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function wsAccept(key) {
  return crypto.createHash('sha1').update(key + WS_GUID).digest('base64');
}

function wsEncodeFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode; header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode; header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

// Incremental frame parser. Calls onData(buffer) for binary/text payload,
// onPing, onClose. Handles fragmentation and masking.
class WsParser {
  constructor(onData, onPing, onClose) {
    this.buf = Buffer.alloc(0);
    this.fragOpcode = -1;
    this.fragParts = [];
    this.onData = onData; this.onPing = onPing; this.onClose = onClose;
  }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < off + 2) return;
        len = this.buf.readUInt16BE(off); off += 2;
      } else if (len === 127) {
        if (this.buf.length < off + 8) return;
        len = Number(this.buf.readBigUInt64BE(off)); off += 8;
      }
      let maskKey = null;
      if (masked) {
        if (this.buf.length < off + 4) return;
        maskKey = this.buf.subarray(off, off + 4); off += 4;
      }
      if (this.buf.length < off + len) return;
      let payload = this.buf.subarray(off, off + len);
      this.buf = this.buf.subarray(off + len);
      if (masked) {
        payload = Buffer.from(payload);
        for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      }
      if (opcode === 8) { this.onClose(); return; }
      if (opcode === 9) { this.onPing(payload); continue; }
      if (opcode === 10) continue;
      if (opcode === 0) {
        this.fragParts.push(payload);
        if (fin) {
          const full = Buffer.concat(this.fragParts);
          this.fragParts = []; this.fragOpcode = -1;
          this.onData(full);
        }
        continue;
      }
      // opcode 1 or 2
      if (fin) this.onData(payload);
      else { this.fragOpcode = opcode; this.fragParts = [payload]; }
    }
  }
}

// ---------- VLESS header ----------

// Returns {version, host, port, headerLen} or null if incomplete/invalid.
// Throws on definitive protocol errors.
function parseVlessHeader(buf, expectedUuid) {
  if (buf.length < 18) return null;
  const version = buf[0];
  const uuid = buf.subarray(1, 17);
  if (!crypto.timingSafeEqual(uuid, expectedUuid)) throw new Error('uuid mismatch');
  const addonLen = buf[17];
  let off = 18 + addonLen;
  if (buf.length < off + 4) return null;
  const command = buf[off]; off += 1;
  if (command !== 1) throw new Error('only TCP supported');
  const port = buf.readUInt16BE(off); off += 2;
  const addrType = buf[off]; off += 1;
  let host;
  if (addrType === 1) {
    if (buf.length < off + 4) return null;
    host = [...buf.subarray(off, off + 4)].join('.'); off += 4;
  } else if (addrType === 2) {
    if (buf.length < off + 1) return null;
    const dlen = buf[off]; off += 1;
    if (buf.length < off + dlen) return null;
    host = buf.subarray(off, off + dlen).toString('utf8'); off += dlen;
  } else if (addrType === 3) {
    if (buf.length < off + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(off + i).toString(16));
    host = parts.join(':'); off += 16;
  } else {
    throw new Error('bad addr type');
  }
  return { version, host, port, headerLen: off };
}

// ---------- Connection handling ----------

function handleUpgrade(req, socket) {
  const url = new URL(req.url, 'http://localhost');
  const line = lines[url.pathname];
  const key = req.headers['sec-websocket-key'];
  if (!line || !key) { socket.destroy(); return; }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${wsAccept(key)}\r\n\r\n`
  );
  socket.setNoDelay(true);

  let upstream = null;
  let upstreamReady = false;
  let pending = Buffer.alloc(0);   // client payload before upstream ready
  let headerBuf = Buffer.alloc(0); // accumulating VLESS header
  let closed = false;

  const closeAll = () => {
    if (closed) return;
    closed = true;
    try { socket.destroy(); } catch {}
    if (upstream) try { upstream.destroy(); } catch {}
  };

  const sendToClient = (buf) => {
    if (closed) return;
    for (let i = 0; i < buf.length; i += 16384) {
      socket.write(wsEncodeFrame(2, buf.subarray(i, i + 16384)));
    }
  };

  const connectUpstream = (host, port, version, firstPayload) => {
    const onConnect = () => {
      upstream.write(
        `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`
      );
    };
    upstream = line.upstreamTls
      ? tls.connect({ host: line.upstreamHost, port: line.upstreamPort, servername: line.upstreamHost }, onConnect)
      : net.connect({ host: line.upstreamHost, port: line.upstreamPort }, onConnect);
    upstream.setNoDelay(true);
    let respBuf = Buffer.alloc(0);
    upstream.on('data', (chunk) => {
      if (!upstreamReady) {
        respBuf = Buffer.concat([respBuf, chunk]);
        const idx = respBuf.indexOf('\r\n\r\n');
        if (idx === -1) {
          if (respBuf.length > 16384) closeAll();
          return;
        }
        const statusLine = respBuf.subarray(0, idx).toString('latin1').split('\r\n')[0];
        if (!/ 200 /.test(statusLine)) { closeAll(); return; }
        upstreamReady = true;
        sendToClient(Buffer.from([version, 0])); // VLESS response header
        const rest = respBuf.subarray(idx + 4);
        if (rest.length) sendToClient(rest);
        if (pending.length) { upstream.write(pending); pending = Buffer.alloc(0); }
        if (firstPayload.length) upstream.write(firstPayload);
        return;
      }
      sendToClient(chunk);
    });
    upstream.on('error', closeAll);
    upstream.on('close', closeAll);
  };

  const parser = new WsParser(
    (data) => {
      if (upstreamReady) { upstream.write(data); return; }
      if (upstream) { pending = Buffer.concat([pending, data]); return; }
      headerBuf = Buffer.concat([headerBuf, data]);
      let parsed;
      try { parsed = parseVlessHeader(headerBuf, line.uuidBytes); }
      catch { closeAll(); return; }
      if (!parsed) {
        if (headerBuf.length > 4096) closeAll();
        return;
      }
      const firstPayload = headerBuf.subarray(parsed.headerLen);
      headerBuf = Buffer.alloc(0);
      connectUpstream(parsed.host, parsed.port, parsed.version, firstPayload);
    },
    (payload) => { if (!closed) socket.write(wsEncodeFrame(10, payload)); },
    closeAll
  );

  socket.on('data', (chunk) => parser.push(chunk));
  socket.on('error', closeAll);
  socket.on('close', closeAll);
}

const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url === '/index.html') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><title>notes</title><p>personal notes sync</p>');
  } else {
    res.writeHead(404); res.end();
  }
});
server.on('upgrade', handleUpgrade);
server.listen(PORT, () => console.log(`relay listening on ${PORT}`));
