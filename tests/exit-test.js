// End-to-end test of the exit, both ways it runs:
//   relay  relay.js --exit: the page is given no exit, it must take the one announced in the relay's welcome
//   alone  exit.js on its own: the page is given the exit's address
// Each time a page (net-p2p.js in this process, node-datachannel's WebRTC, an in-memory allow-list) sends an ICMP
// echo request from its guest address to the target and waits for the reply through WireGuard, the exit, its TUN
// and the NAT.
//
//   node tests/exit-test.js [--target 8.8.8.8]
//
// Needs root, Node 26.1+, node-datachannel (npm install), `ip` and `nft`, and a network that reaches the target;
// without one of the first four it says why and exits 0 (skipped).
import { spawn, execFileSync } from 'node:child_process'
import { readFileSync, rmSync, mkdtempSync } from 'node:fs'
import { generateKeyPairSync, sign } from 'node:crypto'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const skip = why => { console.log(`skipped: ${why}`); process.exit(0) }
const [major, minor] = process.versions.node.split('.').map(Number)
if (major < 26 || (major === 26 && minor < 1)) skip(`needs Node 26.1+ (node:ffi), this is ${process.version}`)
if (process.getuid?.() !== 0) skip('needs root (a TUN device, NAT)')
try { await import('node-datachannel/polyfill') } catch { skip('needs node-datachannel: npm install') }
{ // one exit per host: don't run next to a live one (its 10.0.0.0/8 route would take the replies)
  let routes = ''
  try { routes = execFileSync('ip', ['route']).toString() } catch {}
  const live = routes.split('\n').find(l => l.startsWith('10.0.0.0/8 '))
  if (live) skip(`an exit is already running on this host (${live.trim()})`)
}
for (const cmd of ['ip', 'nft']) { try { execFileSync(cmd, ['--version'], { stdio: 'ignore' }) } catch (e) { if (e.code === 'ENOENT') skip(`needs ${cmd} on PATH`) } }

const dir = fileURLToPath(new URL('..', import.meta.url)) // the repository root
const at = process.argv.indexOf('--target')
const target = at > 0 ? process.argv[at + 1] : '8.8.8.8'
const tmp = mkdtempSync(join(tmpdir(), 'unbox-exit-test-'))
const children = []
const out = {}
let passed = 0
// SIGTERM (the exit removes its nft table and leaves), then SIGKILL for anything still there a second later
const kill = () => new Promise(resolve => {
  const cs = children.splice(0)
  for (const c of cs) c.kill('SIGTERM')
  setTimeout(() => { for (const c of cs) if (c.exitCode === null && c.signalCode === null) { console.log(`(${c.spawnargs.slice(1, 3).join(' ')} ignored SIGTERM: killed)`); c.kill('SIGKILL') } setTimeout(resolve, 200) }, 1000)
})
const done = async code => { await kill(); rmSync(tmp, { recursive: true, force: true }); process.exit(code) }
const fail = why => { console.error(`FAIL: ${why}\n${Object.entries(out).map(([k, v]) => `--- ${k} ---\n${v}`).join('\n')}`); done(1) }
const check = (cond, what) => { if (!cond) fail(what); console.log(`ok ${++passed} - ${what}`) }
setTimeout(() => fail('timed out'), 60000).unref()
const freePort = () => new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })
const start = (name, args) => {
  out[name] = ''
  const c = spawn(process.execPath, args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] })
  c.stdout.on('data', d => { out[name] += d; if (process.env.VERBOSE) process.stdout.write(`[${name}] ${d}`) })
  c.stderr.on('data', d => { out[name] += d; if (process.env.VERBOSE) process.stdout.write(`[${name}!] ${d}`) })
  children.push(c)
}
const waitFor = (name, re) => new Promise(resolve => { const t = setInterval(() => { const m = re.exec(out[name]); if (m) { clearInterval(t); resolve(m) } }, 50) })
const until = cond => new Promise(resolve => { const t = setInterval(() => { if (cond()) { clearInterval(t); resolve() } }, 20) })

const { RTCPeerConnection } = await import('node-datachannel/polyfill')
globalThis.RTCPeerConnection = RTCPeerConnection
process.removeAllListeners('warning')
const { connect } = await import('../net-p2p.js')
const module = await WebAssembly.compile(readFileSync(`${dir}sanstun.wasm`))
const sum = (b, s, e) => { let x = 0; for (let i = s; i < e; i += 2) x += (b[i] << 8) | (b[i + 1] ?? 0); while (x >> 16) x = (x & 0xffff) + (x >> 16); return ~x & 0xffff }

// a page: its own identity, an in-memory allow-list; returns the reply's source and the round trip
async function pingThrough (relayUrl, opts) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const me = { id: publicKey.export({ format: 'jwk' }).x, sign: async b => new Uint8Array(sign(null, b, privateKey)) }
  const allowed = new Set()
  const policy = { allows: async id => allowed.has(id), allow: async id => { allowed.add(id) }, block: async () => {}, isBlocked: async () => false }
  const frames = []
  let established = false
  const log = msg => { if (process.env.VERBOSE) console.log(`[page] ${msg}`); if (msg.includes('established')) established = true }
  const net = await connect({ relay: relayUrl, module, me, n: 0, onFrame: f => frames.push(f), log, ask: async () => 'ignore', policy, ...opts })
  await until(() => established)
  const src = net.ip.split('.').map(Number), dst = target.split('.').map(Number)
  const icmp = Buffer.from([8, 0, 0, 0, 0x12, 0x34, 0, 1, ...Buffer.from('unbox exit test')])
  icmp.writeUInt16BE(sum(icmp, 0, icmp.length), 2)
  const iph = Buffer.from([0x45, 0, 0, 20 + icmp.length, 0, 0, 0x40, 0, 64, 1, 0, 0, ...src, ...dst])
  iph.writeUInt16BE(sum(iph, 0, 20), 10)
  const t0 = performance.now()
  net.send(Buffer.concat([Buffer.from([2, 0, 0, 0, 0, 1, 2, 0, ...src, 8, 0]), iph, icmp]))
  await until(() => frames.some(f => f[14 + 9] === 1 && f[14 + 20] === 0))
  const reply = frames.find(f => f[14 + 9] === 1 && f[14 + 20] === 0)
  const r = { from: [...reply.subarray(26, 30)].join('.'), to: [...reply.subarray(30, 34)].join('.'), ip: net.ip, ms: performance.now() - t0 }
  net.close()
  return r
}

try {
  // ---- relay.js --exit ----
  let port = await freePort()
  start('relay --exit', ['relay.js', '--host', '127.0.0.1', '--port', String(port), '--exit', '--exit-allow-any',
    '--exit-key', join(tmp, 'relay-exit.pem'), '--exit-tun', 'unboxt0'])
  await waitFor('relay --exit', /announcing the exit/)
  let r = await pingThrough(`ws://127.0.0.1:${port}/`, { relayExit: true })
  check(r.from === target && r.to === r.ip, `relay.js --exit: the page took the announced exit; ${target} answered in ${r.ms.toFixed(1)} ms`)
  await kill()

  // ---- exit.js on its own ----
  port = await freePort()
  start('relay', ['relay.js', '--host', '127.0.0.1', '--port', String(port)])
  await waitFor('relay', /unbox relay on/)
  start('exit.js', ['exit.js', '--relay', `ws://127.0.0.1:${port}/`, '--allow-any', '--key', join(tmp, 'exit.pem'), '--tun', 'unboxt1'])
  const [, exitAddr] = await waitFor('exit.js', /\?exit=(\S+)/)
  r = await pingThrough(`ws://127.0.0.1:${port}/`, { exit: exitAddr })
  check(r.from === target && r.to === r.ip, `exit.js: the page given the exit's address; ${target} answered in ${r.ms.toFixed(1)} ms`)

  console.log(`all ${passed} passed`)
  done(0)
} catch (e) { fail(e.stack) }
