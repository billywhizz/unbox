// End-to-end test of net-p2p.js + identity.js + relay.js without a browser:
//
//   node tests/p2p-test.js
//
// Starts relay.js on a free local port and runs three "pages" (A, B, C) as worker threads, each with its own
// identity. Real: the relay, Ed25519 identities and signatures, the knocks, sanstun (WireGuard), ARP and routing.
// Faked (Node has neither): IndexedDB (in memory, per worker) and WebRTC (an RTCPeerConnection whose data channel is
// a BroadcastChannel between the two workers; no ICE).
// Checks: B knocks on A and A allows it; a WireGuard session; an IPv4 packet from B's guest arrives at A's guest
// (and back) from the right source; C knocks on A and A ignores it, so no session and no route from C; D starts
// with its relay down, comes up anyway, and connects once the relay starts. Suspend/resume (a page closes its network
// and connects again, as machine.js does): B, which knocked, knocks on A again from the saved list; then A, which only
// accepted, is suspended, and B notices the closed channel and knocks again. exitMesh: E stands in for an exit; F
// (exitMesh off) sends a machine address it has no link to nowhere, but other addresses to E; G (exitMesh on) sends it to E.
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads'
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { fileURLToPath } from 'node:url'

const dir = fileURLToPath(new URL('..', import.meta.url)) // the repository root

// ---- fakes ----

// enough of IndexedDB for identity.js: open (+ upgrade), object stores (out-of-line keys or keyPath), get/add/put
function fakeIndexedDB () {
  const dbs = new Map()
  const request = fn => {
    const r = {}
    setTimeout(() => { try { r.result = fn(); r.onsuccess?.() } catch (e) { r.error = e; r.onerror?.() } }, 0)
    return r
  }
  return {
    open (name) {
      const r = {}
      setTimeout(() => {
        let db = dbs.get(name)
        const fresh = !db
        if (fresh) {
          const stores = new Map()
          db = {
            objectStoreNames: { contains: n => stores.has(n) },
            createObjectStore (n, o = {}) { stores.set(n, { keyPath: o.keyPath, data: new Map() }) },
            transaction (n) {
              const st = stores.get(n)
              return {
                objectStore: () => ({
                  get: k => request(() => st.data.get(k)),
                  getAll: () => request(() => [...st.data.values()]),
                  delete: k => request(() => { st.data.delete(k) }),
                  put: (v, k) => request(() => { st.data.set(k ?? v[st.keyPath], v) }),
                  add: (v, k) => request(() => { const key = k ?? v[st.keyPath]; if (st.data.has(key)) throw new Error('ConstraintError'); st.data.set(key, v) })
                })
              }
            }
          }
          dbs.set(name, db)
        }
        r.result = db
        if (fresh) r.onupgradeneeded?.()
        r.onsuccess?.()
      }, 0)
      return r
    }
  }
}

// An RTCPeerConnection whose one data channel is a BroadcastChannel named after the offer. No ICE: connected
// once the offerer has the answer. Closing one end closes the other (as SCTP does).
class FakeChannel {
  constructor (name, label) { this.label = label; this.bufferedAmount = 0; this.readyState = 'connecting'; this.bc = null; this.name = name }
  attach () {
    this.bc = new BroadcastChannel(this.name)
    this.bc.onmessage = e => {
      if (e.data === 'open') this.opened()
      else if (e.data === 'close') this.closed()
      else this.onmessage?.({ data: e.data })
    }
  }
  opened () { if (this.readyState === 'open') return; this.readyState = 'open'; this.onopen?.() }
  send (d) { this.bc.postMessage(new Uint8Array(d).buffer) }
  close () { if (this.readyState !== 'closed') this.bc?.postMessage('close'); this.closed() }
  closed () { if (this.readyState === 'closed') return; this.bc?.close(); this.readyState = 'closed'; this.onclose?.() }
}
class FakePeerConnection {
  constructor () { this.connectionState = 'new'; this.remoteDescription = null; this.localDescription = null; this.channel = null; this.id = Math.random().toString(36).slice(2) }
  createDataChannel (label) { this.channel = new FakeChannel(`fake-dc-${this.id}`, label); this.channel.attach(); return this.channel }
  async createOffer () { return { type: 'offer', sdp: this.id } }
  async createAnswer () { return { type: 'answer', sdp: this.remoteDescription.sdp } }
  async setLocalDescription (d) {
    this.localDescription = { ...d, toJSON: () => ({ type: d.type, sdp: d.sdp }) }
    setTimeout(() => this.onicecandidate?.({ candidate: { toJSON: () => ({ candidate: 'fake', sdpMid: '0' }) } }), 0)
    if (d.type === 'answer') this.connected()
  }
  async setRemoteDescription (d) {
    this.remoteDescription = d
    if (d.type === 'offer') {
      const ch = new FakeChannel(`fake-dc-${d.sdp}`, 'wg')
      ch.attach()
      this.channel = ch
      setTimeout(() => this.ondatachannel?.({ channel: ch }), 0)
    } else this.connected()
  }
  connected () {
    this.connectionState = 'connected'
    this.onconnectionstatechange?.()
    setTimeout(() => { this.channel.bc.postMessage('open'); this.channel.opened() }, 50)
  }
  async addIceCandidate () {}
  close () { this.channel?.close(); this.connectionState = 'closed' }
}

// ---- the test ----

if (isMainThread) {
  const port = await new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })
  const relay = spawn(process.execPath, [`${dir}relay.js`, '--host', '127.0.0.1', '--port', String(port), '--stun-port', '0'], { stdio: ['ignore', 'pipe', 'inherit'] })
  let relayLog = ''
  relay.stdout.on('data', d => { relayLog += d })
  await new Promise((resolve, reject) => {
    relay.stdout.on('data', () => { if (relayLog.includes('unbox relay on')) resolve() })
    setTimeout(() => reject(new Error('relay did not start')), 5000)
  })
  const workers = []
  let lateRelay = null
  const stop = code => { for (const w of workers) w.terminate(); relay.kill('SIGKILL'); lateRelay?.kill('SIGKILL'); process.exit(code) }
  let passed = 0
  const check = (cond, what) => {
    if (!cond) { console.error(`FAIL: ${what}\n--- relay log ---\n${relayLog}`); stop(1) }
    console.log(`ok ${++passed} - ${what}`)
  }
  setTimeout(() => { console.error(`FAIL: timed out\n--- relay log ---\n${relayLog}`); stop(1) }, 60000).unref()

  // a page: messages from it are queued; next(type) waits for the next of that type
  function page (name, answer, relayUrl = `ws://127.0.0.1:${port}/`, opts = {}) {
    const w = new Worker(fileURLToPath(import.meta.url), { workerData: { name, answer, relay: relayUrl, opts } })
    workers.push(w)
    const queue = [], waiters = []
    w.on('message', m => {
      if (m.type === 'log') { if (process.env.VERBOSE) console.log(`  [${name}] ${m.msg}`); return }
      const i = waiters.findIndex(x => x.type === m.type)
      if (i >= 0) waiters.splice(i, 1)[0].resolve(m); else queue.push(m)
    })
    w.on('error', e => { console.error(`FAIL: page ${name}: ${e.stack}`); stop(1) })
    return {
      post: m => w.postMessage(m),
      next: type => {
        const i = queue.findIndex(m => m.type === type)
        return i >= 0 ? Promise.resolve(queue.splice(i, 1)[0]) : new Promise(resolve => waiters.push({ type, resolve }))
      }
    }
  }

  const A = page('A', 'allow'), B = page('B', null), C = page('C', null)
  const a = await A.next('up'), b = await B.next('up'), c = await C.next('up')
  check(true, 'identities made with a backup, restored from it, wrong passphrase refused')
  check(a.addr !== b.addr && [a, b, c].every(m => /^10\.\d+\.\d+\.\d+$/.test(m.ip) && Number(m.ip.split('.')[3]) % 16 === 0) && a.gw === '10.0.0.1', `three machines up (A ${a.ip}, B ${b.ip}, C ${c.ip})`)

  B.post({ type: 'knock', to: a.addr })
  const asked = await A.next('asked')
  check(asked.addr === b.addr && asked.ip === b.ip, 'A is asked about B, with B\'s derived address')
  await A.next('established'); await B.next('established')
  check(true, 'WireGuard session A <-> B over the (fake) data channel')

  B.post({ type: 'ping', to: a.ip })
  const atA = await A.next('frame')
  check(atA.src === b.ip && atA.dst === a.ip && atA.payload === 'hello from B', 'B\'s packet reaches A\'s guest (silent until then) from B\'s address')
  A.post({ type: 'ping', to: b.ip })
  const atB = await B.next('frame')
  check(atB.src === a.ip && atB.payload === 'hello from A', 'and A\'s packet reaches B')

  // C knocks; A's page answers 'ignore' this time
  A.post({ type: 'answer', answer: 'ignore' })
  C.post({ type: 'knock', to: a.addr })
  const askedC = await A.next('asked')
  check(askedC.addr === c.addr, 'A is asked about C')
  await new Promise(r => setTimeout(r, 500))
  C.post({ type: 'ping', to: a.ip })
  const statsC = await C.next('stats')
  check(statsC.stats.noroute === 1 && statsC.peers === 0, 'ignored: C has no peer and no route to A')

  // B (which knocked) suspends and resumes: it knocks on A again from the saved list, A lets it in without asking
  B.post({ type: 'suspend' })
  const sb = await B.next('suspended')
  check(sb.knocked.length === 1 && sb.knocked[0] === a.addr, 'suspending B: its knocked list is A')
  B.post({ type: 'resume', knocked: sb.knocked })
  await B.next('established'); await A.next('established')
  B.post({ type: 'ping', to: a.ip })
  const atA2 = await A.next('frame')
  check(atA2.src === b.ip && atA2.payload === 'hello from B', 'B resumed: it knocked on A again, and its packet reaches A')
  // A (which only accepted) suspends and resumes: B sees the channel close and knocks again until A is back
  A.post({ type: 'suspend' })
  const sa = await A.next('suspended')
  check(sa.knocked.length === 0, 'suspending A: it knocked on nobody')
  await B.next('lost')
  check(true, 'B drops A as soon as A\'s channel closes')
  A.post({ type: 'resume', knocked: sa.knocked })
  await A.next('established'); await B.next('established')
  A.post({ type: 'ping', to: b.ip })
  const atB2 = await B.next('frame')
  check(atB2.src === a.ip && atB2.payload === 'hello from A', 'A resumed: B knocked again, and A\'s packet reaches B')

  // exitMesh: E is F's and G's exit (an ordinary page that allows them; it gets their packets as frames)
  const E = page('E', 'allow')
  const e = await E.next('up')
  const F = page('F', null, undefined, { exit: e.addr })
  const f = await F.next('up')
  await F.next('established'); await E.next('established')
  F.post({ type: 'ping', to: a.ip })
  const statsF = await F.next('stats')
  F.post({ type: 'ping', to: '192.0.2.7' })
  const atE = await E.next('frame')
  check(statsF.stats.noroute === 1 && atE.src === f.ip && atE.dst === '192.0.2.7', 'exitMesh off: another machine\'s address (no link) goes nowhere, an internet address goes to the exit')
  const G = page('G', null, undefined, { exit: e.addr, exitMesh: true })
  const g = await G.next('up')
  await G.next('established'); await E.next('established')
  G.post({ type: 'ping', to: a.ip })
  const atE2 = await E.next('frame')
  check(atE2.src === g.ip && atE2.dst === a.ip, 'exitMesh on: another machine\'s address (no link) goes to the exit')

  // D's relay isn't running when it starts: the machine must come up at once, and connect once the relay does
  const port2 = await new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })
  const D = page('D', null, `ws://127.0.0.1:${port2}/`)
  const d = await D.next('up')
  check(d.connectMs < 2000, `D is up without its relay (connect() took ${d.connectMs} ms)`)
  lateRelay = spawn(process.execPath, [`${dir}relay.js`, '--host', '127.0.0.1', '--port', String(port2), '--stun-port', '0'], { stdio: 'ignore' })
  await D.next('relay-up')
  check(true, 'D connects once its relay starts (retried every 5 s)')

  console.log(`all ${passed} passed`)
  stop(0)
} else {
  // ---- a page ----
  const { name, relay, opts } = workerData
  let answer = workerData.answer
  const post = m => parentPort.postMessage(m)
  globalThis.isSecureContext = true
  globalThis.indexedDB = fakeIndexedDB()
  globalThis.RTCPeerConnection = FakePeerConnection
  // B takes its time over signatures, so A's WebRTC messages arrive while it still checks A's `accept` (as they do when a
  // distant relay's messages come in one go): none may be lost
  if (name === 'B') {
    const { subtle } = globalThis.crypto, verify = subtle.verify.bind(subtle)
    subtle.verify = async (...a) => { await new Promise(r => setTimeout(r, 150)); return verify(...a) }
  }

  const { createIdentity, restoreIdentity, identity } = await import('../identity.js')
  const { connect } = await import('../net-p2p.js')
  const module = await WebAssembly.compile(readFileSync(`${dir}sanstun.wasm`))
  // backup round trip: a new identity with a backup, then restored from it (wrong passphrase refused)
  const first = await createIdentity('correct horse battery')
  let refused = false
  try { await restoreIdentity(first.backup, 'wrong passphrase') } catch { refused = true }
  const restored = await restoreIdentity(first.backup, 'correct horse battery')
  if (!refused || restored.id !== first.me.id || (await identity()).id !== first.me.id) throw new Error('identity backup/restore failed')
  const me = await identity()
  const frames = []
  const t0 = Date.now()
  const start = () => connect({
    relay, module, me, n: 0, ...opts,
    onFrame: f => frames.push(f),
    log: msg => {
      post({ type: 'log', msg })
      if (msg.includes('established')) post({ type: 'established' })
      if (msg.includes('gone (channel closed)')) post({ type: 'lost' })
      if (msg.endsWith(': connected') && msg.startsWith('relay ')) post({ type: 'relay-up' })
    },
    ask: async info => { post({ type: 'asked', addr: info.addr, ip: info.ip }); return answer ?? 'ignore' }
  })
  let net = await start()
  const connectMs = Date.now() - t0
  const mac = [0x02, 0x00, ...net.ip.split('.').map(Number)]
  const ipBytes = s => s.split('.').map(Number)
  // an ARP request for the gateway: the page must answer. Not from A: A's guest stays silent until B's packet
  // arrives, as a freshly booted guest does (the page must deliver to it all the same).
  if (name !== 'A') net.send(Uint8Array.from([...Array(6).fill(255), ...mac, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1, ...mac, ...ipBytes(net.ip), 0, 0, 0, 0, 0, 0, ...ipBytes(net.gw)]))
  await new Promise(r => setTimeout(r, 0))
  if (name !== 'A' && !(frames.length === 1 && frames[0][13] === 6 && frames[0][21] === 2)) throw new Error('no ARP reply for the gateway')
  frames.length = 0
  setInterval(() => {
    for (const f of frames.splice(0)) {
      if (f[12] !== 8 || f[13] !== 0) continue
      const ip = f.subarray(14)
      const dot = o => [...ip.subarray(o, o + 4)].join('.')
      post({ type: 'frame', src: dot(12), dst: dot(16), payload: new TextDecoder().decode(ip.subarray(20, (ip[2] << 8) | ip[3])) })
    }
  }, 20)
  post({ type: 'up', addr: net.addr, ip: net.ip, gw: net.gw, connectMs: connectMs })

  parentPort.on('message', m => {
    if (m.type === 'knock') net.knock(m.to)
    else if (m.type === 'answer') answer = m.answer
    else if (m.type === 'suspend') { const knocked = net.knocked(); net.close(); post({ type: 'suspended', knocked }) } // as machine.js
    else if (m.type === 'resume') start().then(n => { net = n; for (const a of m.knocked) net.knock(a) })
    else if (m.type === 'ping') {
      const body = new TextEncoder().encode(`hello from ${name}`)
      const total = 20 + body.length
      const ip = Uint8Array.from([0x45, 0, total >> 8, total & 255, 0, 0, 0, 0, 64, 17, 0, 0, ...ipBytes(net.ip), ...ipBytes(m.to), ...body])
      net.send(Uint8Array.from([0x02, 0, 0, 0, 0, 1, ...mac, 8, 0, ...ip]))
      post({ type: 'stats', stats: net.stats, peers: net.peers.size })
    }
  })
}
