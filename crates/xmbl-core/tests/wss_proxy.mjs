// A TLS WebSocket reverse proxy for the Rust daemon test (tests/daemon.rs), standing in for the nginx a broker runs on
// 443: an https server on 127.0.0.1 that hands each WebSocket upgrade for a configured path to a local ws listener,
// as `location /xmbl-p2p { proxy_pass http://127.0.0.1:<ws port>/; }` does. Args: key.pem cert.pem routes-json,
// routes mapping a path to a port. The first line out is { ready, port }. Never started by anything but the test.
import { createServer } from 'node:https';
import { connect } from 'node:net';
import { readFileSync } from 'node:fs';

const [key, cert, routesJson] = process.argv.slice(2);
const routes = JSON.parse(routesJson);
const server = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
  res.writeHead(404).end();
});
server.on('upgrade', (req, socket, head) => {
  const port = routes[req.url];
  if (!port) return socket.destroy();
  const up = connect(port, '127.0.0.1', () => {
    const h = [];
    for (let i = 0; i < req.rawHeaders.length; i += 2) h.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    up.write(`GET / HTTP/1.1\r\n${h.join('\r\n')}\r\n\r\n`);
    if (head && head.length) up.write(head);
    up.pipe(socket);
    socket.pipe(up);
  });
  const close = () => { up.destroy(); socket.destroy(); };
  up.on('error', close);
  socket.on('error', close);
  up.on('close', close);
  socket.on('close', close);
});
server.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({ ready: true, port: server.address().port }) + '\n');
});
