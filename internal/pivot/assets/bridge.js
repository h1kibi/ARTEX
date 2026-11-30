// Minimal relay endpoint. Run with `node bridge.js` and put it behind the
// target's reverse proxy. Token, header name and expiry are per deployment.
const http = require('http');
const net = require('net');
const crypto = require('crypto');

const TOKEN = '__BRIDGE_TOKEN__';
const HEADER = '__BRIDGE_HEADER__';
const EXPIRY = __BRIDGE_EXPIRY__;
const MODE = '__BRIDGE_MODE__';

function notFound(res) {
  res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end('<!DOCTYPE html><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>');
}

function hmac(message) {
  return crypto.createHmac('sha256', TOKEN).update(message).digest('hex');
}

function parseHeader(value) {
  if (typeof value !== 'string') {
    return null;
  }
  const parts = value.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const expiry = Number(parts[0]);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(expiry) || expiry > EXPIRY || expiry < now) {
    return null;
  }
  const message = parts[0] + '.' + parts[1] + '.' + parts[2];
  const expected = hmac(message);
  if (expected.length !== parts[3].length ||
      !crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts[3]))) {
    return null;
  }
  let target;
  try {
    target = Buffer.from(parts[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch (err) {
    return null;
  }
  return { action: parts[1], target };
}

function splitTarget(target) {
  const index = target.lastIndexOf(':');
  if (index <= 0) {
    return null;
  }
  const port = Number(target.slice(index + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    return null;
  }
  return { host: target.slice(0, index), port };
}

http.createServer((req, res) => {
  const parsed = parseHeader(req.headers[HEADER.toLowerCase()]);
  if (!parsed) {
    notFound(res);
    return;
  }
  if (parsed.action === 'ping') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (parsed.action === 'probe') {
    let body = '';
    req.on('data', (chunk) => {
      if (body.length < 4096) {
        body += chunk.toString();
      }
    });
    req.on('end', () => {
      const ports = [];
      for (const text of body.split(',')) {
        const port = Number(text.trim());
        if (Number.isInteger(port) && port > 0 && port < 65536) {
          ports.push(port);
          if (ports.length >= 32) {
            break;
          }
        }
      }
      const open = [];
      let pending = ports.length;
      if (pending === 0) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('[]');
        return;
      }
      ports.forEach((port) => {
        const socket = net.connect({ host: parsed.target, port }, () => {
          open.push(port);
          socket.destroy();
          if (--pending === 0) {
            open.sort((a, b) => a - b);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(open));
          }
        });
        socket.setTimeout(1500, () => {
          socket.destroy();
          if (--pending === 0) {
            open.sort((a, b) => a - b);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(open));
          }
        });
        socket.on('error', () => {
          if (--pending === 0) {
            open.sort((a, b) => a - b);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(open));
          }
        });
      });
    });
    return;
  }
  if (parsed.action !== 'connect') {
    notFound(res);
    return;
  }
  const endpoint = splitTarget(parsed.target);
  if (!endpoint) {
    notFound(res);
    return;
  }
  const upstream = net.connect({ host: endpoint.host, port: endpoint.port }, () => {
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store',
    });
    req.pipe(upstream);
    upstream.pipe(res);
  });
  upstream.setTimeout(300000, () => upstream.destroy());
  upstream.on('error', () => {
    if (!res.headersSent) {
      res.writeHead(502);
      res.end();
    } else {
      res.end();
    }
  });
  req.on('error', () => upstream.destroy());
  res.on('close', () => upstream.destroy());
}).listen(Number(process.env.PORT || 8080), process.env.HOST || '127.0.0.1');
