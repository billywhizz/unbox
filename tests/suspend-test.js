// Suspend and resume of a machine: the real machine.js, run under Node 26 (JSPI) with stand-ins for what a page has
// and Node doesn't (an in-memory IndexedDB, a minimal document and location, fetch for this directory's files, the
// xterm console). Boots a machine, leaves state behind (a file in /tmp, a background process, a shell variable),
// suspends it (the page's suspend button), then loads machine.js again (a second page) to resume, and checks the
// state is all there and the machine still works.
//
//   node tests/suspend-test.js [--disk]      (--disk: the machine has a 16M disk, written before the suspend)
//
// Skips (exit 0) on Node without JSPI (WebAssembly.Suspending: Node 26).
import { readFileSync } from 'node:fs'
import { extname } from 'node:path'
import { fileURLToPath } from 'node:url'

if (typeof WebAssembly.Suspending !== 'function') { console.log(`skipped: needs JSPI (Node 26), this is ${process.version}`); process.exit(0) }
const DISK = process.argv.includes('--disk')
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
globalThis.location = { search: '?n=0&relay=ws://127.0.0.1:9/', href: 'http://localhost/machine.html', replace (u) { throw new Error(`redirected to ${u}`) } }
const elements = new Map()
const element = id => {
  if (!elements.has(id)) elements.set(id, { id, textContent: '', hidden: true, disabled: false, value: '', onclick: null, addEventListener () {}, append () {}, remove () {} })
  return elements.get(id)
}
globalThis.document = { getElementById: element, createElement: () => element(`new-${elements.size}`), body: { append () {} }, title: '' }
const status = element('status')
const types = { '.wasm': 'application/wasm', '.cpio': 'application/octet-stream' }
globalThis.fetch = async url => new Response(readFileSync(`${dir}${String(url).replace(/^\.?\//, '')}`), { headers: { 'content-type': types[extname(String(url))] ?? 'application/octet-stream' } })
globalThis.indexedDB = fakeIndexedDB()
let out = '', input = null
const dec = new TextDecoder()
globalThis.unkernelConsole = { write (b) { out += dec.decode(b, { stream: true }) }, attach (a) { input = a.input; a.resize(120, 40) }, focus () {} }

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
if (DISK) await type('echo on-disk > /root/file; sync; echo synced', /\nsynced/)
element('suspend').onclick()
await until(() => /suspended \(/.test(status.textContent))
const copied = /suspend: ([\d.]+) of ([\d.]+) MiB copied/.exec(status.textContent)
check(copied, `suspended: ${copied?.[1]} of ${copied?.[2]} MiB copied`)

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
await type('echo $((1+1))works', /2works/)
check(true, 'the resumed machine runs commands')
const names = (await indexedDB.databases()).map(d => d.name)
check(!names.includes('unbox-snapshot-0'), 'the snapshot was deleted once resumed')
console.log(`all ${passed} passed`)
process.exit(0)

// ---- an in-memory IndexedDB: enough for identity.js and machine.js ----
function fakeIndexedDB () {
  const dbs = new Map() // name -> { version, stores: Map(name -> { keyPath, data: Map }) }
  const later = fn => setTimeout(fn, 0)
  function makeDb (name, rec) {
    return {
      name,
      objectStoreNames: { contains: n => rec.stores.has(n) },
      createObjectStore (n, o = {}) { rec.stores.set(n, { keyPath: o.keyPath, data: new Map() }) },
      close () {},
      transaction (names, _mode) {
        const t = { oncomplete: null, onerror: null, onabort: null, pending: 0 }
        const done = () => { if (--t.pending === 0) later(() => t.oncomplete?.()) }
        const request = fn => {
          const r = {}
          t.pending++
          later(() => { try { r.result = fn(); r.onsuccess?.() } catch (e) { r.error = e; r.onerror?.() } done() })
          return r
        }
        t.objectStore = n => {
          const st = rec.stores.get(n)
          if (!st) throw new Error(`no store ${n}`)
          const key = (v, k) => k ?? v[st.keyPath]
          return {
            get: k => request(() => st.data.get(k)),
            getAll: () => request(() => [...st.data.values()]),
            put: (v, k) => request(() => { st.data.set(key(v, k), v) }),
            add: (v, k) => request(() => { if (st.data.has(key(v, k))) throw new Error('ConstraintError'); st.data.set(key(v, k), v) }),
            delete: k => request(() => { st.data.delete(k) })
          }
        }
        t.pending++ // the transaction completes after its requests (and if it has none)
        later(done)
        return t
      }
    }
  }
  return {
    open (name, version = 1) {
      const r = {}
      later(() => {
        let rec = dbs.get(name)
        const old = rec?.version ?? 0
        if (!rec) { rec = { version, stores: new Map() }; dbs.set(name, rec) }
        r.result = makeDb(name, rec)
        if (version > old) { rec.version = version; r.onupgradeneeded?.({ target: r }) }
        r.onsuccess?.()
      })
      return r
    },
    deleteDatabase (name) { const r = {}; later(() => { dbs.delete(name); r.onsuccess?.() }); return r },
    databases: async () => [...dbs.keys()].map(name => ({ name, version: dbs.get(name).version }))
  }
}
