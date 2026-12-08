// Tests for relay.js: starts it on a free local port and drives it with Node's built-in WebSocket client.
//
//   node tests/relay-test.js
//
// Needs Node 22+ (global WebSocket). Exits non-zero on the first failure. The relay over TLS: gen-cert-test.js.
import { spawn } from 'node:child_process'
import { generateKeyPairSync, sign } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { createServer } from 'node:net'
import { createSocket } from 'node:dgram'
import { normalizeRelay, shareLink, DEFAULT_RELAY } from '../identity.js'

const dir = fileURLToPath(new URL('..', import.meta.url)) // the repository root
const port = await new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })
const url = `ws://127.0.0.1:${port}/`
const args = [`${dir}relay.js`, '--host', '127.0.0.1', '--port', String(port), '--stun-port', String(port)] // UDP: the number is free there too
const relay = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'inherit'] })
let relayLog = ''
relay.stdout.on('data', d => { relayLog += d })
const stop = code => { relay.kill('SIGKILL'); process.exit(code) }
await new Promise((resolve, reject) => {
  relay.stdout.on('data', () => { if (relayLog.includes('unbox relay on')) resolve() })
  relay.on('exit', code => reject(new Error(`relay exited (${code})`)))
  setTimeout(() => reject(new Error('relay did not start')), 5000)
})

let passed = 0
function check (cond, what) {
  if (!cond) { console.error(`FAIL: ${what}\n--- relay log ---\n${relayLog}`); stop(1) }
  passed++
  console.log(`ok ${passed} - ${what}`)
}

function identity () {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  return { id: publicKey.export({ format: 'jwk' }).x, privateKey }
}

// A client: queues incoming messages; next() waits for one; closed resolves with { code, reason }.
function client () {
  const ws = new WebSocket(url)
  const queue = [], waiters = []
  const c = { ws, addr: null }
  ws.onmessage = e => { const m = JSON.parse(e.data); const w = waiters.shift(); if (w) w(m); else queue.push(m) }
  c.closed = new Promise(resolve => { ws.onclose = e => resolve({ code: e.code, reason: e.reason }) })
  c.open = new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('connect failed')) })
  c.next = (ms = 2000) => queue.length ? Promise.resolve(queue.shift())
    : new Promise((resolve, reject) => { waiters.push(resolve); setTimeout(() => reject(new Error('timed out waiting for a message')), ms) })
  c.send = obj => ws.send(typeof obj === 'string' ? obj : JSON.stringify(obj))
  return c
}

async function join (who, machine = 0, tamper = false) {
  const c = client()
  await c.open
  const ch = await c.next()
  if (ch.type !== 'challenge') throw new Error(`expected a challenge, got ${JSON.stringify(ch)}`)
  const sig = sign(null, Buffer.from(`unbox-relay-1\n${new URL(url).host}\n${ch.nonce}`), who.privateKey)
  if (tamper) sig[0] ^= 1
  c.send({ type: 'hello', id: who.id, machine, sig: sig.toString('base64url') })
  return c
}

try {
  const http = await fetch(url.replace(/^ws/, 'http'))
  check(http.status === 200 && (await http.text()).startsWith('unbox relay'), 'GET / answers the status line')

  const alice = identity(), bob = identity()
  const a = await join(alice, 0), b = await join(bob, 3)
  const wa = await a.next(), wb = await b.next()
  check(wa.type === 'welcome' && wa.addr === `${alice.id}.0`, 'alice welcomed as <id>.0')
  check(wb.type === 'welcome' && wb.addr === `${bob.id}.3`, 'bob welcomed as <id>.3')

  a.send({ type: 'send', to: wb.addr, data: { kind: 'knock', n: 1 } })
  const got = await b.next()
  check(got.type === 'message' && got.from === wa.addr && got.data.kind === 'knock' && got.data.n === 1, 'message delivered with the sender filled in')

  a.send({ type: 'send', to: `${bob.id}.4`, data: 1, ref: 7 })
  const off = await a.next()
  check(off.type === 'error' && off.error === 'offline' && off.to === `${bob.id}.4` && off.ref === 7, 'offline address reported, ref echoed')

  a.send({ type: 'frobnicate', ref: 'x' })
  const unk = await a.next()
  check(unk.type === 'error' && unk.error === 'unknown type' && unk.ref === 'x', 'unknown type reported, connection kept')

  const mallory = identity()
  const m = await join(mallory, 0, true)
  check((await m.closed).code === 1008, 'bad signature closes with 1008')

  const early = client(); await early.open; await early.next()
  early.send({ type: 'send', to: wa.addr, data: 1 })
  check((await early.closed).code === 1008, 'sending before hello closes with 1008')

  const junk = await join(identity(), 1); await junk.next()
  junk.send('not json')
  check((await junk.closed).code === 1007, 'non-JSON closes with 1007')

  const big = await join(identity(), 1); await big.next()
  big.send({ type: 'send', to: wa.addr, data: 'x'.repeat(17000) })
  check((await big.closed).code === 1009, 'a message over 16 KiB closes with 1009')

  const bin = await join(identity(), 1); await bin.next()
  bin.ws.send(new Uint8Array([1, 2, 3]))
  check((await bin.closed).code === 1003, 'a binary message closes with 1003')

  const a2 = await join(alice, 0)
  const wa2 = await a2.next()
  check(wa2.type === 'welcome' && (await a.closed).code === 1000, 'the same address again replaces the old connection')

  b.send({ type: 'send', to: wa.addr, data: 'hi' })
  check((await a2.next()).data === 'hi', 'messages go to the new connection')

  for (let i = 0; i < 260; i++) b.send({ type: 'send', to: wa.addr, data: i })
  let delivered = 0, limited = 0
  for (let i = 0; i < 260; i++) {
    const r = await b.next(200).catch(() => null)
    if (r?.error === 'rate') limited++
    else if (r === null) break
  }
  while (await a2.next(200).then(() => true, () => false)) delivered++
  check(limited > 0 && delivered >= 190 && delivered + limited === 260, `rate limit: ${delivered} delivered, ${limited} refused`)

  // ---- STUN ----
  const udp = createSocket('udp4')
  await new Promise(resolve => udp.bind(0, '127.0.0.1', resolve))
  const ask = m => new Promise(resolve => { const t = setTimeout(resolve, 300, null); udp.once('message', r => { clearTimeout(t); resolve(r) }); udp.send(m, port, '127.0.0.1') })
  const binding = Buffer.concat([Buffer.from([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]), Buffer.from('transaction!')])
  const r = await ask(binding)
  check(r?.length === 32 && r.readUInt16BE(0) === 0x0101 && r.subarray(4, 20).equals(binding.subarray(4)) &&
    (r.readUInt16BE(26) ^ 0x2112) === udp.address().port && ((r.readUInt32BE(28) ^ 0x2112a442) >>> 0) === 0x7f000001, 'STUN: a binding request gets its own address and port back')
  const bad = Buffer.from(binding); bad[4] = 0
  udp.removeAllListeners('message')
  check(await ask(bad) === null, 'STUN: anything else gets no answer')
  udp.close()

  // ---- addresses and links ----
  check(relayLog.includes(`https://billywhizz.io/unbox/?relay=ws://localhost:${port}\n`), 'it prints a link that opens unbox with this relay')
  const typed = { '192.168.1.10:4000': 'ws://192.168.1.10:4000/', '172.16.0.2:4000': 'ws://172.16.0.2:4000/', '10.0.0.5': 'ws://10.0.0.5/', 'localhost:4000': 'ws://localhost:4000/',
    'nas.local:4000': 'ws://nas.local:4000/', '172.32.0.1:4000': 'wss://172.32.0.1:4000/', 'relay.example.com:4000': 'wss://relay.example.com:4000/',
    '10.example.com': 'wss://10.example.com/', 'https://relay.example.com:4000/': 'wss://relay.example.com:4000/', 'ws://172.16.0.2:4000/': 'ws://172.16.0.2:4000/' }
  for (const [s, want] of Object.entries(typed)) if (normalizeRelay(s) !== want) check(false, `${s} -> ${normalizeRelay(s)}, not ${want}`)
  check(true, 'a typed relay address: ws:// for local ones, wss:// for others, as given with a scheme')
  globalThis.location = { href: 'https://x.test/unbox/machine.html?n=0' }
  const other = shareLink('ID.0', 'ws://172.16.0.2:4000/')
  check(other.searchParams.get('relay') === 'ws://172.16.0.2:4000/' && other.searchParams.get('peer') === 'ID.0' && other.pathname === '/unbox/' &&
    !shareLink('ID.0', DEFAULT_RELAY).searchParams.has('relay'), 'a machine\'s link names the relay, unless it is the default one')

  console.log(`all ${passed} passed`)
  stop(0)
} catch (e) {
  console.error(`FAIL: ${e.stack}\n--- relay log ---\n${relayLog}`)
  stop(1)
}
