// unbox relay: a dumb, open signaling relay. Zero dependencies: plain `node`.
//
//   node relay.js [--host 0.0.0.0] [--port 4000] [--cert cert.pem --key key.pem] [--site https://billywhizz.io/unbox/]
//                 [--stun-port 3478]
//                 [--exit (--exit-allow ID[,ID...] | --exit-allow-any) [--exit-key exit-key.pem] [--exit-tun unbox0]
//                         [--exit-stun stun:HOST:PORT]]
//
// --exit also runs an exit (exit.js: Linux, root, Node 26.1+, `npm install` once) and announces it in every welcome,
// so machines using this relay can reach the network it runs on (and the internet, if that network has it). Only
// for a relay on a private or protected network; the allow list decides who gets through. --exit-stun: a STUN
// server for the exit, needed when it is behind NAT (a cloud instance) so browsers elsewhere can reach it.
// Without --exit: plain node, no npm.
//
// It prints links that open unbox (--site: where its pages are) with this relay. With --cert/--key it serves https + wss://,
// without them http + ws://, which is enough on one computer or a local network: Chrome lets an https page use ws:// to
// localhost and to private IP addresses, after asking. A relay for everyone needs a certificate. GET / answers a one-line
// status (a health check); every other use is a WebSocket upgrade.
//
// It is a STUN server too (RFC 8489, UDP, --stun-port; 0: not): it answers a packet with the address it came from, which is how a
// browser behind a router learns its public address. Two machines on different networks need that to connect. The welcome
// names the port, and pages use it by themselves. Open that UDP port in the firewall as well.
//
// What it does: lets browser tabs find each other. A tab proves it holds an Ed25519 identity key, gets an address
// `<identity>.<machine>`, and can then send small JSON messages to any other connected address. That is all: the
// relay stores nothing, keeps no peer list anyone can read, and never sees machine traffic (that goes peer to peer
// over WebRTC, WireGuard inside). Peers must not trust it for anything but delivery: what matters (the WireGuard
// keys) is signed end to end by the identities themselves.
//
// Protocol (text messages, JSON; binary messages close the connection):
//   relay -> {"type":"challenge","version":1,"nonce":"<base64url, 32 bytes>"}
//   tab   -> {"type":"hello","id":"<identity>","machine":M,"sig":"<base64url>"}
//            id: the raw Ed25519 public key, base64url (43 chars; the JWK "x"); M: 0..15;
//            sig: Ed25519 over the UTF-8 text "unbox-relay-1\n<host>\n<nonce>", <host> being the relay URL's host
//            (host[:port], as the Host header carries it), so a signature for one relay is no use at another.
//   relay -> {"type":"welcome","addr":"<identity>.<M>"[,"stun":<UDP port>][,"exit":"<the exit's address>" with --exit]}
//            (tabs already connected when the exit comes up get {"type":"exit","exit":"<address>"})
//            An address already connected is taken over: the old connection is closed (1000, "replaced").
//   tab   -> {"type":"send","to":"<addr>","data":<any JSON>[,"ref":<any>]}
//   relay -> to <addr>: {"type":"message","from":"<sender addr>","data":...}
//            or back:  {"type":"error","error":"offline","to":"<addr>"[,"ref"]}
//   errors: {"type":"error","error":"rate"|"bad message"|"unknown type"[,"ref"]}; the connection stays open.
//   Protocol violations close it with a WebSocket close code: 1002 (framing), 1003 (binary/fragmented), 1007 (not
//   JSON), 1008 (no/bad hello, too slow a reader, hello timeout), 1009 (message too big).
//
// Limits (constants below): messages up to 16 KiB, a token bucket per connection, connections per IP address and in
// total, 10 s to say hello, a ping every 30 s and a close after 75 s of silence.
import { createSocket } from 'node:dgram'
import { isIPv4 } from 'node:net'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { readFileSync } from 'node:fs'
import { createHash, createPublicKey, randomBytes, verify, X509Certificate } from 'node:crypto'
import { networkInterfaces } from 'node:os'

const MAX_PAYLOAD = 16384        // bytes per message
const MAX_BUFFERED = 1 << 20     // bytes queued to a slow reader before it is closed
const RATE = 20, BURST = 200     // messages per second per connection, after an initial burst (ICE candidates)
const PER_IP = 32, MAX_CONNS = 10000
const HELLO_TIMEOUT = 10000, PING_EVERY = 30000, DEAD_AFTER = 75000 // ms
const MACHINES = 16
const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

const usage = 'usage: node relay.js [--host ADDR] [--port N] [--cert FILE --key FILE] [--site URL] [--stun-port N] ' +
  '[--exit (--exit-allow ID[,ID...] | --exit-allow-any) [--exit-key FILE] [--exit-tun NAME] [--exit-stun URL]]'
const opts = { host: '0.0.0.0', port: '4000', cert: null, key: null, site: 'https://billywhizz.io/unbox/', 'stun-port': '3478', exit: false, 'exit-allow': '', 'exit-allow-any': false,
  'exit-key': 'exit-key.pem', 'exit-tun': 'unbox0', 'exit-stun': null }
const flags = new Set(['exit', 'exit-allow-any'])
const argv = process.argv.slice(2)
for (let i = 0; i < argv.length; i++) {
  const k = argv[i].startsWith('--') ? argv[i].slice(2) : null
  if (k && flags.has(k)) opts[k] = true
  else if (k && k in opts && i + 1 < argv.length) opts[k] = argv[++i]
  else { console.error(usage); process.exit(1) }
}
const port = Number(opts.port)
if (!Number.isInteger(port) || port < 0 || port > 65535 || !opts.cert !== !opts.key) { console.error(usage); process.exit(1) }
const stunPort = Number(opts['stun-port'])
if (!Number.isInteger(stunPort) || stunPort < 0 || stunPort > 65535) { console.error(usage); process.exit(1) }
const tls = !!opts.cert

const log = msg => console.log(`${new Date().toISOString()} ${msg}`)
const short = addr => `${addr.slice(0, 8)}..${addr.slice(addr.lastIndexOf('.'))}`
const conns = new Set()
const peers = new Map()  // addr -> conn
const perIp = new Map()  // remote address -> connection count
const EMPTY = Buffer.alloc(0)

function onRequest (req, res) {
  const body = `unbox relay: ${peers.size} connected\n`
  res.writeHead(req.url === '/' ? 200 : 404, { 'content-type': 'text/plain', 'content-length': body.length })
  res.end(req.method === 'HEAD' ? undefined : body)
}

function refuse (socket, status) {
  socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
}

function onUpgrade (req, socket, head) {
  socket.on('error', () => {})
  const key = req.headers['sec-websocket-key']
  if (req.method !== 'GET' || req.headers.upgrade?.toLowerCase() !== 'websocket' || !key ||
      req.headers['sec-websocket-version'] !== '13') return refuse(socket, '400 Bad Request')
  const ip = socket.remoteAddress ?? '?'
  if (conns.size >= MAX_CONNS || (perIp.get(ip) ?? 0) >= PER_IP) return refuse(socket, '503 Service Unavailable')
  const accept = createHash('sha1').update(key + GUID).digest('base64')
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
  socket.setNoDelay(true)
  const c = { socket, ip, host: req.headers.host ?? '', nonce: randomBytes(32).toString('base64url'), addr: null,
    buf: EMPTY, closed: false, seen: Date.now(), tokens: BURST, last: Date.now(), helloTimer: null }
  conns.add(c)
  perIp.set(ip, (perIp.get(ip) ?? 0) + 1)
  c.helloTimer = setTimeout(() => fail(c, 1008, 'no hello'), HELLO_TIMEOUT)
  socket.on('data', chunk => { c.seen = Date.now(); parse(c, chunk) })
  socket.on('close', () => gone(c))
  sendJSON(c, { type: 'challenge', version: 1, nonce: c.nonce })
  if (head.length) parse(c, head)
}

// ---- WebSocket framing (RFC 6455): client frames masked, unfragmented, at most MAX_PAYLOAD bytes ----

function parse (c, chunk) {
  if (c.closed) return
  const b = c.buf.length ? Buffer.concat([c.buf, chunk]) : chunk
  let p = 0
  while (b.length - p >= 2) {
    const fin = b[p] & 0x80, rsv = b[p] & 0x70, op = b[p] & 0x0f, masked = b[p + 1] & 0x80
    let len = b[p + 1] & 0x7f, hl = 2
    if (len === 126) {
      if (b.length - p < 4) break
      len = b.readUInt16BE(p + 2); hl = 4
    } else if (len === 127) {
      if (b.length - p < 10) break
      const big = b.readBigUInt64BE(p + 2)
      len = big > BigInt(MAX_PAYLOAD) ? Infinity : Number(big); hl = 10
    }
    if (rsv) return fail(c, 1002, 'reserved bits set')
    if (!masked) return fail(c, 1002, 'unmasked client frame')
    if (len > MAX_PAYLOAD) return fail(c, 1009, 'message too big')
    if (b.length - p < hl + 4 + len) break
    const m = p + hl, d = m + 4
    const payload = Buffer.from(b.subarray(d, d + len))
    for (let i = 0; i < len; i++) payload[i] ^= b[m + (i & 3)]
    p = d + len
    if (!fin || op === 0) return fail(c, 1003, 'fragmented messages are not supported')
    if (op === 1) onText(c, payload)
    else if (op === 2) return fail(c, 1003, 'binary messages are not supported')
    else if (op === 8) return close(c, payload.length >= 2 ? payload.readUInt16BE(0) : 1000, '')
    else if (op === 9) write(c, frame(10, payload.subarray(0, 125)))
    else if (op !== 10) return fail(c, 1002, `unknown opcode ${op}`)
    if (c.closed) return
  }
  c.buf = p === b.length ? EMPTY : b.subarray(p)
}

function frame (op, payload) {
  const len = payload.length, hl = len < 126 ? 2 : len < 65536 ? 4 : 10
  const f = Buffer.allocUnsafe(hl + len)
  f[0] = 0x80 | op
  if (hl === 2) f[1] = len
  else if (hl === 4) { f[1] = 126; f.writeUInt16BE(len, 2) }
  else { f[1] = 127; f.writeBigUInt64BE(BigInt(len), 2) }
  payload.copy(f, hl)
  return f
}

function write (c, f) {
  if (c.closed) return
  if (c.socket.writableLength > MAX_BUFFERED) return fail(c, 1008, 'reader too slow')
  c.socket.write(f)
}

const sendJSON = (c, obj) => write(c, frame(1, Buffer.from(JSON.stringify(obj))))

// Sends a close frame and ends the connection (the socket is destroyed if the peer doesn't finish within 2 s).
function close (c, code, reason) {
  if (c.closed) return
  const r = Buffer.from(reason.slice(0, 120))
  const payload = Buffer.allocUnsafe(2 + r.length)
  payload.writeUInt16BE(code === 1005 || code === 1006 || code < 1000 || code > 4999 ? 1000 : code, 0)
  r.copy(payload, 2)
  c.socket.write(frame(8, payload))
  c.closed = true
  c.socket.end()
  setTimeout(() => c.socket.destroy(), 2000).unref()
  gone(c, reason)
}
function fail (c, code, reason) { close(c, code, reason) }

function gone (c, why = 'socket closed') {
  if (!conns.delete(c)) return
  c.closed = true
  clearTimeout(c.helloTimer)
  const n = perIp.get(c.ip) - 1
  if (n > 0) perIp.set(c.ip, n); else perIp.delete(c.ip)
  if (c.addr && peers.get(c.addr) === c) {
    peers.delete(c.addr)
    log(`${short(c.addr)} left (${why}); ${peers.size} connected`)
  }
}

// ---- messages ----

function onText (c, payload) {
  let m
  try { m = JSON.parse(payload.toString('utf8')) } catch { return fail(c, 1007, 'not JSON') }
  if (!m || typeof m !== 'object' || Array.isArray(m)) return fail(c, 1007, 'not a JSON object')
  if (!c.addr) return hello(c, m)
  if (!take(c)) return sendJSON(c, { type: 'error', error: 'rate', ...ref(m) })
  if (m.type === 'send') {
    if (typeof m.to !== 'string' || !('data' in m)) return sendJSON(c, { type: 'error', error: 'bad message', ...ref(m) })
    const to = peers.get(m.to)
    if (!to) return sendJSON(c, { type: 'error', error: 'offline', to: m.to, ...ref(m) })
    sendJSON(to, { type: 'message', from: c.addr, data: m.data })
  } else sendJSON(c, { type: 'error', error: 'unknown type', ...ref(m) })
}

const ref = m => 'ref' in m ? { ref: m.ref } : {}

function hello (c, m) {
  if (m.type !== 'hello') return fail(c, 1008, 'hello first')
  if (typeof m.id !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(m.id) ||
      !Number.isInteger(m.machine) || m.machine < 0 || m.machine >= MACHINES ||
      typeof m.sig !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(m.sig)) return fail(c, 1008, 'bad hello')
  let ok = false
  try {
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: m.id }, format: 'jwk' })
    ok = verify(null, Buffer.from(`unbox-relay-1\n${c.host}\n${c.nonce}`), key, Buffer.from(m.sig, 'base64url'))
  } catch {}
  if (!ok) return fail(c, 1008, 'bad signature')
  clearTimeout(c.helloTimer)
  const addr = `${m.id}.${m.machine}`
  const old = peers.get(addr)
  if (old) close(old, 1000, 'replaced')
  c.addr = addr
  peers.set(addr, c)
  sendJSON(c, { type: 'welcome', addr, ...(stunUp && { stun: stunPort }), ...(exitAddr && { exit: exitAddr }) })
  log(`${short(addr)} joined; ${peers.size} connected`)
}

// token bucket: RATE messages per second, up to BURST saved up
function take (c) {
  const now = Date.now()
  c.tokens = Math.min(BURST, c.tokens + (now - c.last) * RATE / 1000)
  c.last = now
  if (c.tokens < 1) return false
  c.tokens--
  return true
}

// keepalive: a ping every PING_EVERY; anything received counts as alive
setInterval(() => {
  const now = Date.now()
  for (const c of conns) {
    if (now - c.seen > DEAD_AFTER) { c.socket.destroy(); gone(c, 'no reply') } else write(c, frame(9, EMPTY))
  }
}, PING_EVERY).unref()

const server = tls
  ? createHttpsServer({ cert: readFileSync(opts.cert), key: readFileSync(opts.key) }, onRequest)
  : createHttpServer(onRequest)
server.on('upgrade', onUpgrade)
server.on('clientError', (_, socket) => socket.destroy())
server.listen(port, opts.host, () => {
  const { address, port } = server.address()
  log(`unbox relay on ${tls ? 'wss' : 'ws'}://${address}:${port}/`)
  for (const [what, host] of reachableAt(address)) console.log(`  ${what}: ${opts.site}?relay=${tls ? 'wss' : 'ws'}://${host}:${port}`)
  if (opts.exit) startExit()
})
// Where browsers can reach this relay: the certificate's names, or without one this computer and its private addresses.
function reachableAt (address) {
  if (tls) {
    const names = new X509Certificate(readFileSync(opts.cert)).subjectAltName ?? ''
    return [...names.matchAll(/(?:DNS|IP Address):([^,\s]+)/g)].map(m => m[1]).filter(n => !/[*:]/.test(n)).map(n => ['open', n])
  }
  const local = ['on this computer', 'localhost']
  if (address.startsWith('127.') || address === '::1') return [local]
  const own = Object.entries(networkInterfaces()).filter(([name]) => !name.startsWith('unbox') && name !== opts['exit-tun']) // not an exit's TUN
    .flatMap(([, addresses]) => addresses).filter(i => i.family === 'IPv4' && !i.internal).map(i => i.address)
  const ips = (address === '0.0.0.0' || address === '::' ? own : [address]).filter(ip => /^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(ip))
  return [...(own.includes(address) ? [] : [local]), ...ips.map(ip => ['on your network', ip])]
}

// ---- STUN: a binding request is answered with the address it came from ----
const STUN_COOKIE = 0x2112a442
const STUN_RATE = 50 // answers per second and address (answers are a little bigger than requests, and the sender can be forged)
let stunUp = false
if (stunPort) {
  const stun = createSocket(opts.host.includes(':') ? 'udp6' : 'udp4')
  let answered = new Map()
  setInterval(() => { answered = new Map() }, 1000).unref()
  stun.on('message', (m, from) => {
    if (m.length < 20 || m.readUInt16BE(0) !== 0x0001 || m.readUInt16BE(2) !== m.length - 20 || m.readUInt32BE(4) !== STUN_COOKIE) return
    const n = answered.get(from.address) ?? 0
    if (n >= STUN_RATE || answered.size > 50000) return
    answered.set(from.address, n + 1)
    const ip = from.address.replace(/^::ffff:/, '')
    if (!isIPv4(ip)) return // the relay's socket is IPv4 unless --host says otherwise
    const r = Buffer.alloc(32)
    r.writeUInt16BE(0x0101, 0) // binding success
    r.writeUInt16BE(12, 2)
    m.copy(r, 4, 4, 20) // cookie and transaction id
    r.writeUInt16BE(0x0020, 20) // XOR-MAPPED-ADDRESS, 8 bytes: 0, family, port, address
    r.writeUInt16BE(8, 22)
    r[25] = 1
    r.writeUInt16BE(from.port ^ (STUN_COOKIE >>> 16), 26)
    r.writeUInt32BE((Buffer.from(ip.split('.').map(Number)).readUInt32BE(0) ^ STUN_COOKIE) >>> 0, 28)
    stun.send(r, from.port, from.address, () => {})
  })
  stun.on('error', e => { log(`STUN on UDP port ${stunPort}: ${e.message}${stunUp ? '' : ': going on without'}`); if (!stunUp) stun.close() })
  stun.bind(stunPort, opts.host, () => { stunUp = true; log(`STUN on UDP port ${stunPort}`) })
}

// ---- --exit: exit.js in this process, connected over a loopback-only plain listener (no certificate needed) ----
let exitAddr = null
function startExit () {
  const loop = createHttpServer(onRequest)
  loop.on('upgrade', onUpgrade)
  loop.listen(0, '127.0.0.1', async () => {
    try {
      const { startExit } = await import('./exit.js')
      const exit = await startExit({ relay: `ws://127.0.0.1:${loop.address().port}/`, log,
        allow: opts['exit-allow'].split(',').map(s => s.trim()).filter(Boolean), allowAny: opts['exit-allow-any'],
        key: opts['exit-key'], tun: opts['exit-tun'], stun: opts['exit-stun'] })
      exitAddr = exit.addr
      for (const c of peers.values()) if (c.addr !== exitAddr) sendJSON(c, { type: 'exit', exit: exitAddr }) // those already here
      log(`announcing the exit ${short(exitAddr)} in every welcome`)
    } catch (e) { console.error(`--exit: ${e.message}`); process.exit(1) }
  })
}
