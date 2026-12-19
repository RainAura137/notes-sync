// Relay entry (Deno Deploy): VLESS-over-WebSocket -> upstream HTTPS CONNECT proxy.
// Config via LINES_JSON env: {"lines":{"hk":{"uuid","path","upstream_host","upstream_port","upstream_tls"}}}
const cfg = JSON.parse(Deno.env.get("LINES_JSON") || '{"lines":{}}');
const byPath = new Map();
for (const [name, l] of Object.entries(cfg.lines || {})) byPath.set(l.path, { name, ...l });

function uuidBytes(u) {
  const h = u.replace(/-/g, "");
  const b = new Uint8Array(16);
  for (let i = 0; i < 16; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
  return b;
}
function eq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

// Parse VLESS header; returns {host, port, rest} or null.
function parseVless(buf, line) {
  if (buf.length < 18) return null;
  if (buf[0] !== 0) return null;
  if (!eq(buf.subarray(1, 17), uuidBytes(line.uuid))) return null;
  let o = 17;
  const addonsLen = buf[o]; o += 1 + addonsLen;
  if (buf.length < o + 4) return null;
  const cmd = buf[o]; o += 1;
  if (cmd !== 1) return null; // TCP only
  const port = (buf[o] << 8) | buf[o + 1]; o += 2;
  const atyp = buf[o]; o += 1;
  let host;
  if (atyp === 1) { host = [...buf.subarray(o, o + 4)].join("."); o += 4; }
  else if (atyp === 2) { const len = buf[o]; o += 1; host = new TextDecoder().decode(buf.subarray(o, o + len)); o += len; }
  else if (atyp === 3) {
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(((buf[o + i * 2] << 8) | buf[o + i * 2 + 1]).toString(16));
    host = parts.join(":"); o += 16;
  } else return null;
  return { host, port, rest: buf.subarray(o) };
}

async function handleWs(ws, line) {
  let upstream = null, buf = new Uint8Array(0), ready = false;
  const queue = [];
  const send = (data) => { try { ws.send(data); } catch (_) {} };
  ws.onmessage = async (ev) => {
    let data = ev.data;
    if (typeof data === "string") data = new TextEncoder().encode(data);
    else if (data instanceof ArrayBuffer) data = new Uint8Array(data);
    else if (data instanceof Blob) data = new Uint8Array(await data.arrayBuffer());
    if (!ready) {
      const merged = new Uint8Array(buf.length + data.length);
      merged.set(buf); merged.set(data, buf.length); buf = merged;
      const parsed = parseVless(buf, line);
      if (!parsed) { if (buf.length > 4096) ws.close(); return; }
      ready = true;
      try {
        upstream = line.upstream_tls
          ? await Deno.connectTls({ hostname: line.upstream_host, port: line.upstream_port })
          : await Deno.connect({ hostname: line.upstream_host, port: line.upstream_port });
        const target = parsed.host.includes(":") ? `[${parsed.host}]:${parsed.port}` : `${parsed.host}:${parsed.port}`;
        await upstream.write(new TextEncoder().encode(
          `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\nProxy-Connection: keep-alive\r\n\r\n`));
        // read CONNECT response headers
        const rbuf = new Uint8Array(8192);
        let resp = new Uint8Array(0), headerEnd = -1;
        while (headerEnd < 0) {
          const n = await upstream.read(rbuf);
          if (n === null) throw new Error("upstream closed");
          const m = new Uint8Array(resp.length + n);
          m.set(resp); m.set(rbuf.subarray(0, n), resp.length); resp = m;
          const s = new TextDecoder().decode(resp);
          headerEnd = s.indexOf("\r\n\r\n");
          if (!s.startsWith("HTTP/1.1 200") && !s.startsWith("HTTP/1.0 200")) throw new Error("CONNECT failed: " + s.slice(0, 60));
        }
        send(new Uint8Array([0, 0])); // VLESS response header
        const leftover = resp.subarray(headerEnd + 4);
        if (leftover.length) send(leftover);
        if (parsed.rest.length) await upstream.write(parsed.rest);
        for (const q of queue) await upstream.write(q);
        queue.length = 0;
        // pipe upstream -> ws
        (async () => {
          const b = new Uint8Array(65536);
          try {
            while (true) {
              const n = await upstream.read(b);
              if (n === null) break;
              send(b.slice(0, n));
            }
          } catch (_) {}
          try { ws.close(); } catch (_) {}
        })();
      } catch (e) {
        console.log("relay error:", e.message);
        try { ws.close(); } catch (_) {}
      }
    } else if (upstream) {
      try { await upstream.write(data); } catch (_) { try { ws.close(); } catch (_) {} }
    } else {
      queue.push(data);
    }
  };
  ws.onclose = () => { try { upstream?.close(); } catch (_) {} };
  ws.onerror = () => { try { upstream?.close(); } catch (_) {} };
}

Deno.serve({ port: Number(Deno.env.get("PORT") || 8000) }, (req) => {
  const url = new URL(req.url);
  const line = byPath.get(url.pathname);
  if (line && req.headers.get("upgrade")?.toLowerCase() === "websocket") {
    const { socket, response } = Deno.upgradeWebSocket(req);
    handleWs(socket, line);
    return response;
  }
  return new Response(
    "<!doctype html><html><head><title>notes-sync</title></head><body><h1>notes-sync</h1><p>Personal notes sync service.</p></body></html>",
    { headers: { "content-type": "text/html; charset=utf-8" } });
});
