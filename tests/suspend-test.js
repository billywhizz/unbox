// Suspend and resume of a machine: the real machine.js and kernel.js, run under Node 26 (JSPI) with stand-ins for what a page has
// and Node doesn't (an in-memory IndexedDB, a minimal document and location, fetch for this directory's files, the
// xterm console). Boots a machine, leaves state behind (a file in /tmp, a background process, a shell variable),
// suspends it (the page's suspend button), then loads machine.js again (a second page) to resume, and checks the
// state is all there and the machine still works.
//
//   node tests/suspend-test.js [--no-jit] [--disk [--export FILE]]   (--no-jit: with ?jit=0; --disk: the machine has a 16M disk, written before the
//        suspend; --export: afterwards the disk is downloaded as the landing page does, a gzipped raw image, to FILE)
//
// Skips (exit 0) on Node without JSPI (WebAssembly.Suspending: Node 26).
import { readFileSync, writeFileSync } from 'node:fs'
import { extname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { fakeIndexedDB } from './fake-idb.js'
import { runKernel } from '../kernel.js'

if (typeof WebAssembly.Suspending !== 'function') { console.log(`skipped: needs JSPI (Node 26), this is ${process.version}`); process.exit(0) }
const DISK = process.argv.includes('--disk')
const JIT = !process.argv.includes('--no-jit')
const dir = fileURLToPath(new URL('..', import.meta.url))
let passed = 0
const check = (cond, what) => {
  if (!cond) { console.error(`FAIL: ${what}\n--- status ---\n${status.textContent}\n--- console (tail) ---\n${out.slice(-2000)}`); process.exit(1) }
  console.log(`ok ${++passed} - ${what}`)
}
setTimeout(() => check(false, 'timed out'), 120000).unref()

// ---- what a page has ----
globalThis.window = globalThis
globalThis.addEventListener = () => {}
globalThis.isSecureContext = true
globalThis.location = { search: `?n=0&relay=ws://127.0.0.1:9/${JIT ? '' : '&jit=0'}`, href: 'http://localhost/machine.html', replace (u) { throw new Error(`redirected to ${u}`) } }
const elements = new Map()
const element = id => {
  if (!elements.has(id)) elements.set(id, { id, textContent: '', hidden: true, disabled: false, value: '', onclick: null, addEventListener () {}, append (...kids) { for (const k of kids) this.textContent += `${k.textContent ?? k}\n` }, remove () {} })
  return elements.get(id)
}
globalThis.document = { getElementById: element, createElement: () => element(`new-${elements.size}`), body: { append () {} }, title: '' }
const status = element('log') // machine.js appends one line element per message
const types = { '.wasm': 'application/wasm', '.cpio': 'application/octet-stream' }
globalThis.fetch = async url => new Response(readFileSync(`${dir}${String(url).replace(/^\.?\//, '')}`), { headers: { 'content-type': types[extname(String(url))] ?? 'application/octet-stream' } })
globalThis.indexedDB = fakeIndexedDB()
// The kernel's worker, in this thread (it shares the in-memory IndexedDB): the real messages, over a MessageChannel.
// tests/worker-test.js runs it in a thread of its own.
globalThis.Worker = class {
  constructor () { const { port1, port2 } = new MessageChannel(); this.port = port1; this.inner = port2; runKernel(port2) }
  set onmessage (f) { this.port.onmessage = f }
  postMessage (m, transfer) { this.port.postMessage(m, transfer) }
  terminate () { this.port.close() }
}
let out = '', input = null
const dec = new TextDecoder()
globalThis.unkernelConsole = { write (b, drawn) { out += dec.decode(b, { stream: true }); drawn() }, attach (a) { input = a.input; a.resize(120, 40) }, focus () {} }

const until = (cond, ms = 60000) => new Promise((resolve, reject) => {
  const t0 = Date.now()
  const t = setInterval(() => { if (cond()) { clearInterval(t); resolve() } else if (Date.now() - t0 > ms) { clearInterval(t); reject(new Error('waited too long')) } }, 20)
})
const type = async (line, expect) => { const from = out.length; input(`${line}\r`); await until(() => expect.test(out.slice(from))) }

// ---- an identity and a machine, as the landing page makes them ----
const { createIdentity, addMachine } = await import('../identity.js')
await createIdentity()
await addMachine({ name: 'test', mem: 64, disk: DISK ? '16M' : null })

// ---- page 1: boot, leave state, suspend ----
await import('../machine.js?page=1')
await until(() => /# $/.test(out))
check(true, `booted to a shell${DISK ? ' (disk formatted and mounted on /root)' : ''}`)
await type('echo state-$((6*7)) > /tmp/state; X=kept; sleep 1000 & echo pid=$!', /pid=\d+/)
const pid = /pid=(\d+)/.exec(out)[1]
// a loop hot enough for the JIT (jit.js): compiled before the suspend, and again after the resume
const HOT = 'i=0; s=0; while [ $i -lt 20000 ]; do i=$((i+1)); s=$((s+i*3)); done; echo sum=$s'
await type(HOT, /sum=600030000/)
if (DISK) await type('echo on-disk > /root/file; sync; echo synced', /\nsynced/)
element('suspend').onclick()
await until(() => /suspended \(/.test(status.textContent))
const copied = /suspend: ([\d.]+) of ([\d.]+) MiB copied/.exec(status.textContent)
check(copied, `suspended: ${copied?.[1]} of ${copied?.[2]} MiB copied`)
const jit = /jit: (\d+) compiled .* (\d+) failed/.exec(status.textContent)
check(JIT ? jit && Number(jit[1]) > 10 && jit[2] === '0' : !jit, JIT ? `the JIT compiled the hot loop (${jit?.[0]})` : 'no JIT with ?jit=0')

// ---- page 2: resume ----
const before = out.length
await import('../machine.js?page=2')
await until(() => /resume: [\d.]+ MiB copied in/.test(status.textContent))
check(/resuming the snapshot of/.test(status.textContent), 'page 2 found the snapshot and resumed it (kw_resume, not _start)')
const fresh = out.slice(before)
check(!/Linux version|Run \/init/.test(fresh), 'no boot messages after the resume')
await type('cat /tmp/state; echo X=$X; kill -0 ' + pid + ' && echo sleeper-alive', /sleeper-alive/)
const after = out.slice(before)
check(/state-42/.test(after) && /X=kept/.test(after), 'the file in /tmp and the shell variable survived')
check(/sleeper-alive/.test(after), `the background process (pid ${pid}) survived`)
if (DISK) { await type('cat /root/file', /on-disk/); check(true, 'the disk is as it was') }
await type(HOT, /sum=600030000/)
await type('echo $((1+1))works', /2works/)
check(true, 'the resumed machine runs commands')
const at = process.argv.indexOf('--export')
if (DISK && at > 0) {
  await type('echo exported > /root/exported; sync; echo synced', /\nsynced/)
  await new Promise(r => setTimeout(r, 300)) // the guest's flush reaches IndexedDB
  const { machine, disk } = await import('../identity.js')
  const { exportDisk } = await import('../disks.js')
  const d = await disk((await machine(0)).disk)
  const gz = new Uint8Array(await new Response(exportDisk(d).pipeThrough(new CompressionStream('gzip'))).arrayBuffer())
  writeFileSync(process.argv[at + 1], gz)
  check(gz.length > 0, `disk exported: ${d.size >> 20} MiB disk, ${(gz.length / 1024).toFixed(0)} KiB gzipped (${process.argv[at + 1]})`)
}
const names = (await indexedDB.databases()).map(d => d.name)
check(!names.includes('unbox-snapshot-0'), 'the snapshot was deleted once resumed')
console.log(`all ${passed} passed`)
process.exit(0)
