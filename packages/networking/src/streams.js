// DIRECT STREAMS BETWEEN NAMED PEERS.
//
// Pubsub (floodsub) floods every message to every subscriber and carries one JSON payload per message, so bulk
// data over it is neither private to the two parties nor fast. This module carries bytes over a libp2p stream
// opened between two named peers: a direct TCP/WS link when one exists, a dcutr hole-punched link when the two
// are NAT'd, and the circuit relay only as the fallback (`allowRelay`). The relay's per-connection data limit
// (circuit-relay-v2 default 128 KiB, see XMBL_RELAY_DATA_LIMIT in node.js) still applies to relayed links, which
// is why a relayed transfer is the fallback and not the path.
//
// Framing is a 4-byte big-endian length followed by that many bytes. A frame is a message; a stream carries any
// number of them. `readFrames` yields whole frames however the transport split them.

export const MAX_FRAME = 64 * 1024 * 1024; // one frame never exceeds 64 MiB; split larger payloads across frames

const toBytes = (chunk) => (chunk instanceof Uint8Array ? chunk : chunk.subarray());

/** Is this connection (or stream's connection) carried by a circuit relay rather than a direct link? */
export function isRelayed(connection) {
  if (!connection) return false;
  if (connection.limits) return true;
  try { return String(connection.remoteAddr).includes('/p2p-circuit'); } catch { return false; }
}

/** Write one length-prefixed frame, honouring backpressure. */
export async function writeFrame(stream, bytes) {
  const body = bytes instanceof Uint8Array ? bytes : new TextEncoder().encode(String(bytes));
  if (body.length > MAX_FRAME) throw new Error(`frame of ${body.length} bytes exceeds MAX_FRAME ${MAX_FRAME}`);
  const head = new Uint8Array(4);
  new DataView(head.buffer).setUint32(0, body.length, false);
  if (!stream.send(head)) await stream.onDrain();
  // Large bodies are sent in 256 KiB slices so one send never parks megabytes in the write buffer.
  const SLICE = 256 * 1024;
  for (let o = 0; o < body.length; o += SLICE) {
    if (!stream.send(body.subarray(o, Math.min(o + SLICE, body.length)))) await stream.onDrain();
  }
}

export const writeJSON = (stream, obj) => writeFrame(stream, new TextEncoder().encode(JSON.stringify(obj)));

/** Async generator of whole frames (Uint8Array) from a stream, until the remote closes its write side. */
export async function* readFrames(stream, { maxFrame = MAX_FRAME } = {}) {
  let buf = new Uint8Array(0);
  for await (const chunk of stream) {
    const c = toBytes(chunk);
    const next = new Uint8Array(buf.length + c.length);
    next.set(buf, 0); next.set(c, buf.length);
    buf = next;
    while (buf.length >= 4) {
      const len = new DataView(buf.buffer, buf.byteOffset, 4).getUint32(0, false);
      if (len > maxFrame) throw new Error(`incoming frame of ${len} bytes exceeds limit ${maxFrame}`);
      if (buf.length < 4 + len) break;
      yield buf.slice(4, 4 + len);
      buf = buf.slice(4 + len);
    }
  }
  if (buf.length) throw new Error(`stream ended mid-frame (${buf.length} stray bytes)`);
}

/** A reader that hands out frames one at a time: `const r = frameReader(s); const a = await r.next();` */
export function frameReader(stream, opts) {
  const it = readFrames(stream, opts);
  return {
    async next() { const { value, done } = await it.next(); if (done) throw new Error('stream closed before the expected frame'); return value; },
    async json() { return JSON.parse(new TextDecoder().decode(await this.next())); },
    async rest() { const out = []; for await (const f of it) out.push(f); return out; },
  };
}
