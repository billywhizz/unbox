// kernel.js: the kernel and its host: everything of a machine that needs no page. Runs in a Web Worker
// (kernel-worker.js), started by machine.js, so a busy guest never holds up the page.
//
// A small host for unkernel's Linux (kernel.wasm): a WASI preview 1 subset (console, clocks, random, argv, the initrd as
// the file "initrd"), JSPI task switching, the JIT (jit.js), the kwblk disk (IndexedDB), suspend and resume, and the
// kernel's end of the kwnet network device. The network itself (WebRTC) and the terminal are the page's.
//
// With several CPUs (cpus > 1) it runs the SMP kernel, kernel-smp.wasm, on a shared memory (the page must be cross-origin
// isolated: sw.js). This is then CPU 0, which has every device; the kernel starts the others through wasm_cpu_start, each
// in a worker of its own (cpu.js). They stop with this worker.
//
// runKernel(port): port is the worker's global scope, or any MessagePort (the tests). Messages, { t, ... }:
//   from the page  boot { n, name, mem, cpus, disk (its record or null), cmdline, append, jit }   first, once
//                  net { net: { ip, gw } | null }   the guest's network, when the page knows (the boot waits for it)
//                  frame { f }   an Ethernet frame for the guest
//                  input { s }, size { cols, rows }   the terminal's
//                  shown { n }   the terminal has drawn n bytes of output (one CPU; else console.js)
//                  suspend, hidden   the suspend button; the tab is hidden or closing
//   to the page    log { text, at }   a line for the log (at: ms since the epoch)
//                  state { cls, what }   the status light
//                  out { seq, bytes }, frame { f }   console output (console.js); an Ethernet frame from the guest
//                  con { con }, cpu { port }   several CPUs: the console's shared state; another CPU, which sends its `out` there
//                  disk   there was disk activity
//                  started   the kernel runs (it can be suspended)
//                  suspended { saved }, suspend-failed
//                  done   stopped and everything is saved
import { snapshotDb } from './identity.js'
import { openDisk } from './disks.js'
import { createJit } from './jit.js'
import { consoleState, consoleWriter, shown } from './console.js'

export const MAX_CPUS = 16 // NR_CPUS of kernel-smp.wasm

export function runKernel (port) {
  const early = [] // messages before boot (none expected) and until the handlers exist
  port.onmessage = e => {
    if (e.data.t !== 'boot') { early.push(e); return }
    run(port, e.data, early).catch(err => {
      if (err?.reported) return
      port.postMessage({ t: 'log', text: `ERROR: ${err?.stack ?? err}`, at: performance.timeOrigin + performance.now() })
      port.postMessage({ t: 'state', cls: 'st-exit', what: 'failed' })
    })
  }
}

async function run (port, { n: N, name, mem, cpus = 1, disk: diskRec, cmdline, append, jit: useJit }, early) {
  const post = (m, transfer = []) => port.postMessage(m, transfer)
  const t0 = performance.now()
  const mark = text => post({ t: 'log', text, at: performance.timeOrigin + performance.now() })
  const state = (cls, what) => post({ t: 'state', cls, what })
  const fail = msg => { mark(`ERROR: ${msg}`); state('st-exit', 'failed'); throw Object.assign(new Error(msg), { reported: true }) }
  let CMDLINE = cmdline // replaces the kernel's own command line; append adds to it

  // ---- what the page sends ----
  const IRQ_CONSOLE = 1, IRQ_NET = 2
  const decoder = new TextDecoder(), encoder = new TextEncoder()
  let exited = false
  let dv = null, i32 = null, irqAddr = 0 // set once the kernel is instantiated
  function raise (bit) { if (irqAddr) { Atomics.or(i32, irqAddr >> 2, 1 << bit); Atomics.notify(i32, irqAddr >> 2) } } // other CPUs set bits too
  let idleWake = null
  function wake () { const w = idleWake; idleWake = null; if (w) w() }
  const input = [] // bytes typed
  // The console size the kernel reads (rows << 16 | cols; 0 = unknown, the tty keeps its default).
  let consoleSize = 0
  const rxq = [] // frames for the guest it hasn't taken yet
  const rxStats = { dropped: 0 }
  let con = null, out = null // the console: set below, when the number of CPUs is certain
  let net = null, resolveNet
  const netReady = new Promise(resolve => { resolveNet = resolve })
  const on = {
    net: m => resolveNet(m.net),
    frame: m => { if (rxq.length > 1024) { rxStats.dropped++; return } rxq.push(m.f); raise(IRQ_NET); wake() },
    input: m => { for (const b of encoder.encode(m.s)) input.push(b); raise(IRQ_CONSOLE); wake() },
    size: ({ cols, rows }) => {
      const size = ((Math.min(rows, 0xffff) << 16) | Math.min(cols, 0xffff)) >>> 0
      if (!cols || !rows || size === consoleSize) return
      consoleSize = size
      raise(IRQ_CONSOLE); wake()
    },
    shown: m => shown(con, m.n),
    suspend: () => {}, hidden: () => {} // set below
  }
  port.onmessage = e => on[e.data.t]?.(e.data)
  for (const e of early.splice(0)) port.onmessage(e)

  // Lets the messages that have arrived be handled. A MessageChannel: nested setTimeout(0)s are held to 4 ms each.
  const yields = new MessageChannel(), yielding = []
  yields.port1.onmessage = () => yielding.shift()()
  const yieldToMessages = () => new Promise(r => { yielding.push(r); yields.port2.postMessage(0) })

  let lastDisk = 0
  function diskActivity () { const now = performance.now(); if (now - lastDisk > 150) { lastDisk = now; post({ t: 'disk' }) } }

  // ---- IndexedDB, and the snapshot of a suspended machine (see suspend / resume) ----
  const idb = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
  const txDone = t => new Promise((resolve, reject) => { t.oncomplete = () => resolve(); t.onerror = t.onabort = () => reject(t.error) })
  const openSnapshots = () => {
    const r = indexedDB.open(snapshotDb(N), 1)
    r.onupgradeneeded = () => r.result.createObjectStore('state')
    return idb(r)
  }
  async function loadSnapshot () {
    const names = (await indexedDB.databases?.()) ?? []
    if (!names.some(d => d.name === snapshotDb(N))) return null
    const db = await openSnapshots()
    const s = await idb(db.transaction('state').objectStore('state').get('snapshot'))
    db.close()
    return s ?? null
  }
  async function forgetSnapshot () { await idb(indexedDB.deleteDatabase(snapshotDb(N))) }
  const saved = await loadSnapshot().catch(e => { mark(`resume: could not read the snapshot (${e}): booting`); return null })
  // A suspended machine goes on with the CPUs it had. Without shared memory several can't run: then don't start (booting
  // would discard what was saved).
  if (saved) cpus = saved.header.cpus ?? 1
  cpus = Math.max(1, Math.min(cpus, MAX_CPUS))
  if (cpus > 1 && typeof SharedArrayBuffer !== 'function') fail(`${name} was suspended with ${cpus} CPUs, and this page can't run more than one now (it isn't cross-origin isolated): reload it, or open it in the browser window it was suspended in. Its saved state is kept.`)
  const smp = cpus > 1
  con = consoleState(smp)
  out = consoleWriter(con, post)
  if (smp) post({ t: 'con', con })

  // ---- memory, before the compile ----
  // Allocated first: after a streaming compile Chrome failed it with "WebAssembly.Memory(): could not allocate
  // memory" (a 32-bit wasm memory reserves GiBs of address space for its guards, and the tab's budget is limited).
  const pages = mem * 16
  function newMemory (memory64) {
    const desc = memory64 ? { initial: BigInt(pages), maximum: BigInt(pages), address: 'i64', shared: smp } : { initial: pages, maximum: pages, shared: smp }
    try { return new WebAssembly.Memory(desc) } catch (e) { mark(`memory allocation failed once: ${e.message}`); return null }
  }
  let memory = newMemory(false)
  if (!memory) { await new Promise(r => setTimeout(r, 0)); memory = newMemory(false) }
  if (!memory) fail('could not allocate the guest memory')
  mark(`${name}: memory allocated (${mem} MiB${smp ? `, shared by ${cpus} CPUs` : ''})`)

  // ---- disk: the disk attached to this machine (landing page), kept in IndexedDB ----
  // One kwblk disk (wda, mounted on /root by joos init; joos_disk_format=1 formats a blank one on first boot), in the
  // disk's own database (disks.js): store `chunks` (64 KiB chunks keyed by index; a missing chunk reads as zeros, an
  // all-zero one is deleted), store `meta` ({ size, created }). The size is fixed when the disk is made.
  const CHUNK = 65536
  let disk = null // { db, size, cache: Map<index, Uint8Array>, dirty: Set<index>, stats }
  const diskReady = diskRec && (async () => {
    const db = await openDisk(diskRec)
    const meta = await idb(db.transaction('meta').objectStore('meta').get('disk'))
    disk = { db, name: diskRec.name, size: meta.size, created: meta.created, cache: new Map(), dirty: new Set(), timer: null,
      stats: { reads: 0, writes: 0, flushes: 0, loaded: 0, stored: 0 } }
    return disk
  })()

  // ---- load ----
  // compileStreaming on a cacheable response: Chrome keeps the module's optimized code in its code cache, keyed on the
  // HTTP cache entry, once enough of it has tiered up (a few seconds after a load).
  // The initrd is checked with the server each time (304 if it's the same): its init has to know what this file puts on the
  // kernel command line, and an old one from the browser's cache may not (2026-12-08: it powered off at once).
  const KERNEL = smp ? 'kernel-smp.wasm' : 'kernel.wasm'
  const [kernelResp, initrdResp] = await Promise.all([fetch(KERNEL), fetch('initrd.cpio', { cache: 'no-cache' })])
  if (!kernelResp.ok || !initrdResp.ok) fail(`fetch failed: ${KERNEL} ${kernelResp.status}, initrd.cpio ${initrdResp.status}`)
  const kernelCopy = kernelResp.clone() // the import types are read from the bytes
  const [module, bytes, initrd] = await Promise.all([
    WebAssembly.compileStreaming(kernelResp),
    kernelCopy.arrayBuffer().then(b => new Uint8Array(b)),
    initrdResp.arrayBuffer().then(b => new Uint8Array(b)),
  ])
  mark(`fetched + compiled: kernel ${(bytes.length / 1048576).toFixed(1)} MiB, initrd ${(initrd.length / 1048576).toFixed(1)} MiB`)

  // The import section, read from the binary: an i64 result must be a BigInt.
  function readImports (b) {
    const d = new TextDecoder()
    let p = 8
    const uleb = () => { let r = 0, s = 1, x; do { x = b[p++]; r += (x & 0x7f) * s; s *= 128 } while (x & 0x80); return r }
    const name = () => { const n = uleb(); const s = d.decode(b.subarray(p, p + n)); p += n; return s }
    const types = [], imports = []
    let memory = null
    while (p < b.length) {
      const id = b[p++]; const size = uleb(); const end = p + size
      if (id === 1) {
        for (let n = uleb(); n > 0; n--) {
          if (b[p++] !== 0x60) throw new Error('type section: only plain function types')
          const params = []; for (let k = uleb(); k > 0; k--) params.push(b[p++])
          const results = []; for (let k = uleb(); k > 0; k--) results.push(b[p++])
          types.push({ params, results })
        }
      } else if (id === 2) {
        for (let n = uleb(); n > 0; n--) {
          const mod = name(), field = name(), kind = b[p++]
          if (kind === 0) imports.push({ mod, field, type: types[uleb()] })
          else if (kind === 2) { const flags = b[p++]; const min = uleb(); const max = (flags & 1) ? uleb() : null; memory = { min, max, shared: !!(flags & 2), memory64: !!(flags & 4) } }
          else throw new Error(`import kind ${kind} (${mod}.${field})`)
        }
        break
      }
      p = end
    }
    return { imports, memory }
  }
  const { imports: importList, memory: memImport } = readImports(bytes)
  // Added before " -- " if there is one: what follows it is init's argv (joos init's program).
  const appendArg = (c, a) => { const i = c.indexOf(' -- '); return i < 0 ? `${c} ${a}` : `${c.slice(0, i)} ${a}${c.slice(i)}` }
  // The kernel's default command line is its custom section unkernel.cmdline (joos init's settings); quiet is added.
  if (CMDLINE === null) {
    const s = WebAssembly.Module.customSections(module, 'unkernel.cmdline')
    CMDLINE = appendArg(s.length ? new TextDecoder().decode(new Uint8Array(s[0])) : 'console=hvc0 rdinit=/init', 'quiet')
  }
  if (append) CMDLINE = appendArg(CMDLINE, append)
  // Program arguments on the kernel command line are percent-encoded (joos init decodes them): no spaces or quotes.
  const pct = s => s.replace(/[^A-Za-z0-9._\/=:,@+-]/g, c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`)
  net = await netReady // the page's answer: { ip, gw }, or null without a network
  if (net) {
    // joos init's joos_ip gives a /30; the mesh needs a /8 (every peer reached through the made-up gateway), so the
    // guest program is wrapped in a busybox sh that sets eth0 up first, then starts through /bin/kwnet-offload (kwnet's
    // TSO/SG/checksum offloads off: each IP packet is encrypted as it is).
    const i = CMDLINE.indexOf(' -- '), argc = /(^| )joos_argc=(\d+)/.exec(CMDLINE)
    if (i < 0 || !argc) fail('network: the kernel command line has no "joos_argc=N -- PROGRAM"')
    const script = `ip link set lo up; ip addr add ${net.ip}/8 dev eth0; ip link set eth0 up; ip route add default via ${net.gw}; exec /bin/kwnet-offload eth0 "$@"`
    CMDLINE = `${CMDLINE.slice(0, i).replace(/(^| )joos_argc=\d+/, `$1joos_argc=${Number(argc[2]) + 4}`)} -- /bin/sh -c ${pct(script)} sh${CMDLINE.slice(i + 3)}`
  }
  if (diskReady) {
    try { await diskReady } catch (e) { fail(e.message) }
    mark(`disk: ${disk.name}, ${(disk.size / 1048576).toFixed(0)} MiB in IndexedDB (made ${disk.created})`)
    CMDLINE = appendArg(CMDLINE, 'joos_disk=wda joos_disk_format=1')
  }

  // joos init sets the console to 200x50 unless told its size (after that, resizes reach the guest by themselves)
  if (consoleSize) CMDLINE = appendArg(CMDLINE, `joos_winsize=${consoleSize & 0xffff}x${consoleSize >>> 16}`)

  if (memImport.memory64) { memory = newMemory(true); if (!memory) fail('could not allocate a memory64 guest memory') }
  const u8 = new Uint8Array(memory.buffer)
  dv = new DataView(memory.buffer)
  i32 = new Int32Array(memory.buffer)

  let switches = 0, firstOutput = false, ex = null // ex: the kernel's exports
  const finishCode = code => finish(code, ['power off', 'halt', 'restart'][code] ?? (code === 253 ? `panic: ${stderrText}` : 'proc_exit'))
  function finish (code, why) {
    if (exited) return
    exited = true
    for (const w of workers) w.terminate()
    if (jit?.stats.compiled) mark(jit.summary())
    state('st-exit', `stopped (exit ${code})`)
    mark(`exit ${code} (${why}), ${switches} task switches`)
    const done = () => post({ t: 'done' }) // the page ends this worker: the guest's memory is free
    if (disk) {
      const s = disk.stats
      diskPersist(true).then(() => mark(`disk: ${s.reads} reads, ${s.writes} writes, ${s.flushes} flushes; ${s.loaded} chunks loaded, ${s.stored} stored`),
        e => mark(`disk: final write failed: ${e}`)).then(done)
    } else done()
  }

  // ---- WASI preview 1 ----

  const E = { SUCCESS: 0, AGAIN: 6, BADF: 8, INVAL: 28, NOENT: 44, ROFS: 69 }
  const args = ['vmlinux', CMDLINE].map(a => encoder.encode(`${a}\0`))
  const fds = new Map([[0, { type: 'stdin' }], [1, { type: 'stdout' }], [2, { type: 'stderr' }],
    [3, { type: 'dir', name: encoder.encode('/'), files: new Map([['initrd', initrd]]) }]])
  let stderrText = ''
  let monoOffset = 0 // a resumed machine's monotonic clock continues from the snapshot
  // ns since epoch() (ms, on the clock that every worker shares)
  const epoch = () => performance.timeOrigin + t0 - monoOffset / 1e6
  const monoNs = () => Math.round((performance.now() - t0) * 1e6) + monoOffset
  const clockNs = id => id === 0 ? Date.now() * 1e6 : monoNs()
  function * iovecs (iovs, n) { for (let i = 0; i < n; i++) yield [dv.getUint32(iovs + 8 * i, true), dv.getUint32(iovs + 8 * i + 4, true)] }
  const never = () => new Promise(() => {})

  function ready (subs) {
    const events = []
    for (const s of subs) {
      const e = { userdata: s.userdata, type: s.tag, error: 0, nbytes: 0 }
      if (s.tag === 0) { if (clockNs(s.clock) >= s.deadline) events.push(e); continue }
      const f = fds.get(s.fd)
      if (!f || f.type === 'dir') e.error = E.BADF
      else if (s.tag === 1) {
        if (f.type === 'stdin') { if (!input.length) continue; e.nbytes = input.length }
        else if (f.type === 'file') e.nbytes = f.data.length - f.pos
        else e.error = E.BADF
      } else if (f.type === 'stdin') e.error = E.BADF
      events.push(e)
    }
    return events
  }
  function writeEvents (out, nevents, events) {
    events.forEach((e, i) => {
      const b = out + 32 * i
      for (let j = 0; j < 32; j += 8) dv.setBigUint64(b + j, 0n, true)
      dv.setBigUint64(b, e.userdata, true); dv.setUint16(b + 8, e.error, true); dv.setUint8(b + 10, e.type)
      dv.setBigUint64(b + 16, BigInt(e.nbytes), true)
    })
    dv.setUint32(nevents, events.length, true)
  }

  const wasi = {
    args_sizes_get (argc, size) { dv.setUint32(argc >>> 0, args.length, true); dv.setUint32(size >>> 0, args.reduce((n, a) => n + a.length, 0), true); return E.SUCCESS },
    args_get (argv, buf) { argv >>>= 0; buf >>>= 0; args.forEach((a, i) => { dv.setUint32(argv + 4 * i, buf, true); u8.set(a, buf); buf += a.length }); return E.SUCCESS },
    clock_time_get (id, _precision, time) {
      time >>>= 0
      if (id === 0) { dv.setBigUint64(time, BigInt(Date.now()) * 1000000n, true); return E.SUCCESS }
      if (id > 3) return E.INVAL
      const ns = monoNs()
      dv.setUint32(time, ns >>> 0, true); dv.setUint32(time + 4, Math.floor(ns / 4294967296), true)
      return E.SUCCESS
    },
    random_get (buf, len) { buf >>>= 0; for (let off = 0; off < len; off += 65536) { const n = Math.min(len - off, 65536); u8.set(crypto.getRandomValues(new Uint8Array(n)), buf + off) } return E.SUCCESS },
    fd_write (fd, iovs, n, nwritten) {
      let total = 0
      for (const [p, len] of iovecs(iovs >>> 0, n)) {
        if (!len) continue
        if (fd === 1) { if (!firstOutput) { firstOutput = true; mark('first console byte'); state('st-run', 'running') } out.write(u8.slice(p, p + len)) }
        else if (fd === 2) stderrText = (stderrText + decoder.decode(u8.slice(p, p + len))).slice(-4096)
        else return E.BADF
        total += len
      }
      dv.setUint32(nwritten >>> 0, total, true)
      return E.SUCCESS
    },
    fd_read (fd, iovs, n, nread) {
      const f = fds.get(fd)
      if (!f) return E.BADF
      let total = 0
      if (f.type === 'stdin') {
        for (const [p, len] of iovecs(iovs >>> 0, n)) {
          const take = Math.min(len, input.length)
          u8.set(input.splice(0, take), p)
          total += take
          if (take < len) break
        }
        if (!total && n) return E.AGAIN
      } else if (f.type === 'file') {
        for (const [p, len] of iovecs(iovs >>> 0, n)) {
          const take = Math.min(len, f.data.length - f.pos)
          u8.set(f.data.subarray(f.pos, f.pos + take), p); f.pos += take; total += take
          if (take < len) break
        }
      } else return E.BADF
      dv.setUint32(nread >>> 0, total, true)
      return E.SUCCESS
    },
    fd_close (fd) { const f = fds.get(fd); if (!f || f.type !== 'file') return E.BADF; fds.delete(fd); return E.SUCCESS },
    fd_filestat_get (fd, buf) {
      const f = fds.get(fd); if (!f) return E.BADF
      buf >>>= 0
      for (let j = 0; j < 64; j += 8) dv.setBigUint64(buf + j, 0n, true)
      dv.setUint8(buf + 16, f.type === 'file' ? 4 : f.type === 'dir' ? 3 : 2)
      dv.setBigUint64(buf + 24, 1n, true)
      if (f.type === 'file') dv.setBigUint64(buf + 32, BigInt(f.data.length), true)
      return E.SUCCESS
    },
    fd_prestat_get (fd, buf) { const f = fds.get(fd); if (!f || f.type !== 'dir') return E.BADF; dv.setUint32(buf >>> 0, 0, true); dv.setUint32((buf >>> 0) + 4, f.name.length, true); return E.SUCCESS },
    fd_prestat_dir_name (fd, path, len) { const f = fds.get(fd); if (!f || f.type !== 'dir') return E.BADF; u8.set(f.name.subarray(0, len), path >>> 0); return E.SUCCESS },
    path_open (dirfd, _df, path, pathLen, oflags, _rb, _ri, _ff, opened) {
      const d = fds.get(dirfd); if (!d || d.type !== 'dir') return E.BADF
      if (oflags & (1 | 8)) return E.ROFS
      path >>>= 0
      const nm = decoder.decode(u8.slice(path, path + pathLen)).replace(/^(\.?\/)+/, '')
      const data = d.files.get(nm); if (!data) return E.NOENT
      let fd = 4; while (fds.has(fd)) fd++
      fds.set(fd, { type: 'file', data, pos: 0 })
      dv.setUint32(opened >>> 0, fd, true)
      return E.SUCCESS
    },
    // Suspends (JSPI) only when nothing is ready; a timer or a key ends the wait.
    poll_oneoff: new WebAssembly.Suspending((inp, out, nsubs, nevents) => {
      if (exited) return never()
      if (!nsubs) return E.INVAL
      inp >>>= 0; out >>>= 0; nevents >>>= 0
      const subs = []
      let wait = Infinity
      for (let i = 0; i < nsubs; i++) {
        const b = inp + 48 * i
        const s = { userdata: dv.getBigUint64(b, true), tag: dv.getUint8(b + 8), clock: 0, deadline: 0, fd: -1 }
        if (s.tag === 0) {
          s.clock = dv.getUint32(b + 16, true)
          const timeout = Number(dv.getBigUint64(b + 24, true))
          s.deadline = (dv.getUint16(b + 40, true) & 1) ? timeout : clockNs(s.clock) + timeout
          wait = Math.min(wait, (s.deadline - clockNs(s.clock)) / 1e6)
        } else s.fd = dv.getUint32(b + 16, true)
        subs.push(s)
      }
      const now = ready(subs)
      if (input.length) raise(IRQ_CONSOLE)
      // never suspend with frames waiting: return (maybe with no events) so the kernel's NAPI takes them
      if (rxq.length) raise(IRQ_NET)
      if (now.length || rxq.length) { writeEvents(out, nevents, now); return E.SUCCESS }
      return new Promise(resolve => {
        let timer = null
        const done = () => {
          if (timer !== null) clearTimeout(timer)
          idleWake = null
          if (exited) return
          if (input.length) raise(IRQ_CONSOLE)
          writeEvents(out, nevents, ready(subs))
          resolve(E.SUCCESS)
        }
        idleWake = done
        if (wait !== Infinity) timer = setTimeout(done, Math.max(0, wait))
        if (workers.length) { // an interrupt from another CPU changes the word, and notifies
          const w = Atomics.waitAsync(i32, irqAddr >> 2, 0, Math.max(0, Math.min(wait, 60000)))
          if (w.async) w.value.then(() => { if (idleWake === done) done() })
          else if (w.value === 'not-equal') queueMicrotask(() => { if (idleWake === done) done() })
        }
      })
    }),
    // Every ~20 ms while the guest is busy: take the page's messages, and wait while the terminal is behind.
    sched_yield: new WebAssembly.Suspending(async () => {
      if (exited) return never()
      await yieldToMessages()
      await out.drained()
      return exited ? never() : E.SUCCESS
    }),
    proc_exit: new WebAssembly.Suspending(code => {
      finishCode(code)
      return never()
    }),
  }

  // ---- JSPI task switching (as in the lo host) ----

  const STACK_DROPPED = Symbol('stack dropped')
  const dropThenable = { then (_, reject) { reject(STACK_DROPPED) } }
  const stackDropped = () => new Promise(resolve => resolve(dropThenable))
  const resumers = new Map()
  function dropStack (task) { const r = resumers.get(task); if (!r) return; resumers.delete(task); r(dropThenable) }
  function onTrap (e) { if (e === STACK_DROPPED) return; finish(254, `trap: ${e?.stack ?? e}\n${stderrText}`) }
  let retFromFork = null

  // hot guest code compiled to wasm (jit.js); ?jit=0: off
  const jit = !useJit ? null : createJit({ memory, memory64: memImport.memory64, shared: memImport.shared, log: mark })

  // ---- the other CPUs (cpu.js) ----
  const workers = []
  const initFlag = () => Number(ex.__wasm_init_memory_flag?.value ?? 0)
  const fromCpu = {
    log: m => mark(m.text),
    stderr: m => { stderrText = (stderrText + m.text).slice(-4096) },
    exit: m => finishCode(m.code),
    trap: m => finish(254, `trap: ${m.text}\n${stderrText}`)
  }
  function startCpu (cpu, idle) {
    if (cpu < 1 || cpu >= cpus || exited) return -38 // ENOSYS
    const worker = new Worker(new URL('./cpu-worker.js', import.meta.url), { type: 'module', name: `unbox ${name} CPU ${cpu}` })
    worker.onmessage = e => fromCpu[e.data.t](e.data)
    worker.onerror = e => finish(254, `CPU ${cpu}'s worker failed: ${e.message ?? 'it did not start'}`)
    const { port1, port2 } = new MessageChannel() // its console output, straight to the page
    post({ t: 'cpu', port: port1 }, [port1])
    worker.postMessage({ cpu, cpus, idle, resume: !!resumed, module, memory, memory64: memImport.memory64, initFlag: initFlag(), irqWord0: irqAddr, epoch: epoch(), jit: useJit, con, page: port2 }, [port2])
    workers.push(worker)
    return 0
  }

  const unkernel = {
    // several CPUs (only the SMP kernel imports these)
    wasm_init_flag: () => BigInt(initFlag()),
    wasm_cpu_count: () => cpus,
    wasm_cpu_start: startCpu,
    wasm_stack_drop: dropStack, // the task runs on another CPU now, on a fresh stack
    wasm_switch_to: new WebAssembly.Suspending((prev, next, isNew, prevDead) => {
      if (exited) return never()
      switches++
      const parked = prevDead ? stackDropped() : new Promise(resolve => resumers.set(prev, resolve))
      if (isNew) {
        dropStack(next)
        queueMicrotask(() => retFromFork(prev, next).then(() => finish(255, 'task returned from ret_from_fork'), onTrap))
      } else {
        const resume = resumers.get(next)
        if (!resume) { finish(255, `switch to unknown task 0x${next.toString(16)}`); return never() }
        resumers.delete(next)
        resume(prev)
      }
      return parked
    }),
    wasm_snapshot_point: (result, blocker, freeMap, freeBits) => snapshotPoint(result, Number(blocker), Number(freeMap), Number(freeBits)),
    wasm_dump_stacktrace (buf) { u8[Number(buf)] = 0 },
    wasm_driver_console_size: () => consoleSize,
    ...jit?.imports ?? { kw_host_jit_caps: () => 0 }, // without: kwemu interprets everything
  }
  // kwnet (?net=): net_init(mac), net_send(buf, len), net_rx_len(), net_recv(buf, max), as in the lo host.
  // Pointers and lengths may come as BigInt (i64), and an i64 result must be one.
  const netImports = {
    wasm_driver_net_init (mac) {
      // locally administered, unicast: 02:00 + the guest's IPv4 address (as the lo host)
      u8.set([0x02, 0x00, ...net.ip.split('.').map(Number)], Number(mac))
      return 0
    },
    wasm_driver_net_send (buf, len) {
      buf = Number(buf); len = Number(len)
      const f = u8.slice(buf, buf + len)
      post({ t: 'frame', f }, [f.buffer])
      return len
    },
    wasm_driver_net_rx_len () { return rxq.length ? rxq[0].length : 0 },
    wasm_driver_net_recv (buf, max) {
      const f = rxq.shift()
      if (!f) return 0
      buf = Number(buf); max = Number(max)
      if (!buf || f.length > max) { rxStats.dropped++; return 0 }
      u8.set(f, buf)
      return f.length
    },
  }
  // kwblk (?disk=), as the lo host's --disk but asynchronous where IndexedDB is: a struct kwblk_req (u32 dev, u32 op,
  // u64 sector, u64 bytes, u32 nr_segs, s32 status @28, then nr_segs x { u64 addr, u64 len } of linear guest
  // addresses). submit() returning <= 0 completes the request at once (reads of cached chunks, writes, which go to the
  // cache: a volatile write cache, KWBLK_F_FLUSH); 1 means later: the status is written at +28, the request queued
  // for reap() and IRQ 3 raised. Requests run in order: once one is pending, the rest queue behind it.
  const IRQ_BLOCK = 3, EIO = 5, ENXIO = 6, EOPNOTSUPP = 95
  const blockDone = []
  let blockQueue = Promise.resolve(), blockPending = 0
  const chunkKeys = (off, len) => { const k = []; for (let c = Math.floor(off / CHUNK); c * CHUNK < off + len; c++) k.push(c); return k }
  function diskRequest (req) {
    const op = dv.getUint32(req + 4, true)
    const off = Number(dv.getBigUint64(req + 8, true)) * 512
    const segs = []
    for (let i = 0, n = dv.getUint32(req + 24, true); i < n; i++) {
      const s = req + 32 + 16 * i
      segs.push([Number(dv.getBigUint64(s, true)), Number(dv.getBigUint64(s + 8, true))])
    }
    const len = segs.reduce((a, s) => a + s[1], 0)
    return { op, off, len, segs }
  }
  // Copies between the guest segments and the cached chunks (all of them loaded).
  function diskCopy ({ op, off, segs }) {
    diskActivity()
    for (let [addr, len] of segs) {
      while (len > 0) {
        const c = Math.floor(off / CHUNK), o = off % CHUNK, n = Math.min(len, CHUNK - o)
        let chunk = disk.cache.get(c)
        if (op === 0) u8.set(chunk.subarray(o, o + n), addr)
        else { chunk.set(u8.subarray(addr, addr + n), o); disk.dirty.add(c) }
        addr += n; off += n; len -= n
      }
    }
  }
  async function diskLoad (keys) {
    const missing = keys.filter(c => !disk.cache.has(c))
    if (!missing.length) return
    const store = disk.db.transaction('chunks').objectStore('chunks')
    const got = await Promise.all(missing.map(c => idb(store.get(c))))
    missing.forEach((c, i) => { if (!disk.cache.has(c)) disk.cache.set(c, got[i] ? new Uint8Array(got[i]) : new Uint8Array(CHUNK)) })
    disk.stats.loaded += missing.length
  }
  // Writes the dirty chunks in one transaction (all-zero ones are deleted). strict for a guest flush.
  async function diskPersist (strict) {
    clearTimeout(disk.timer); disk.timer = null
    if (!disk.dirty.size) return
    const t = disk.db.transaction('chunks', 'readwrite', { durability: strict ? 'strict' : 'relaxed' })
    const store = t.objectStore('chunks')
    for (const c of disk.dirty) {
      const chunk = disk.cache.get(c)
      if (chunk.every(b => b === 0)) store.delete(c)
      else store.put(chunk.slice().buffer, c)
    }
    disk.stats.stored += disk.dirty.size
    disk.dirty.clear()
    await txDone(t)
  }
  const writeBehind = () => { if (!disk.timer) disk.timer = setTimeout(() => diskPersist(false).catch(e => mark(`disk write-behind failed: ${e}`)), 1000) }
  function blockComplete (req, status) { dv.setInt32(req + 28, status, true); blockDone.push(req); raise(IRQ_BLOCK); wake() }
  const diskImports = {
    wasm_driver_block_info (dev, info) {
      if (Number(dev) !== 0) return -1 // one disk: end of the probe
      info = Number(info)
      dv.setBigUint64(info, BigInt(disk.size), true)
      dv.setUint32(info + 8, 2, true) // KWBLK_F_FLUSH
      dv.setUint32(info + 12, 0, true) // 512-byte logical blocks
      return 0
    },
    wasm_driver_block_submit (req) {
      if (suspended) return 1 // after the snapshot point nothing reaches the disk: the request never completes
      req = Number(req)
      if (dv.getUint32(req, true) !== 0) return -ENXIO
      const r = diskRequest(req)
      if (r.op !== 0 && r.op !== 1 && r.op !== 2) return -EOPNOTSUPP
      if (r.op !== 2 && r.off + r.len > disk.size) return -EIO
      const keys = r.op === 2 ? [] : chunkKeys(r.off, r.len)
      // at once: nothing queued and every chunk cached (a flush always waits for IndexedDB)
      if (!blockPending && r.op !== 2 && keys.every(c => disk.cache.has(c))) {
        diskCopy(r)
        if (r.op === 0) disk.stats.reads++; else { disk.stats.writes++; writeBehind() }
        return 0
      }
      blockPending++
      blockQueue = blockQueue.then(async () => {
        let status = 0
        try {
          if (r.op === 2) { await diskPersist(true); disk.stats.flushes++ }
          else {
            await diskLoad(keys); diskCopy(r)
            if (r.op === 0) disk.stats.reads++; else { disk.stats.writes++; writeBehind() }
          }
        } catch (e) { mark(`disk: ${e}`); status = -EIO }
        blockPending--
        blockComplete(req, status)
      })
      return 1
    },
    wasm_driver_block_reap () { return blockDone.shift() ?? 0 },
  }
  // whatever is dirty goes to IndexedDB when the tab is hidden or closed (best effort: the page's message may come too late)
  on.hidden = () => { if (disk && !suspended) diskPersist(false).catch(e => mark(`disk write failed: ${e}`)) }

  const enodev = /^wasm_driver_(fb|input|sound|vsock|shm|net)_init$|^wasm_driver_block_info$/
  for (const { mod, field, type } of importList) {
    if (mod !== 'unkernel' || field in unkernel) continue
    const own = net && field in netImports ? netImports[field] : disk && field in diskImports ? diskImports[field] : null
    if (own) {
      unkernel[field] = type.results[0] === 0x7e ? (...a) => BigInt(own(...a)) : own
      continue
    }
    const value = enodev.test(field) ? -19 : field === 'wasm_driver_net_init' ? -1 : 0
    unkernel[field] = type.results[0] === 0x7e ? () => BigInt(value) : () => value
  }
  const missing = importList.filter(i => !(i.mod === 'env' || (i.mod === 'unkernel' ? i.field in unkernel : i.field in wasi)))
  if (missing.length) fail(`unresolved imports: ${missing.map(i => `${i.mod}.${i.field}`).join(', ')}`)

  // ---- suspend / resume (unkernel's parking; the lo host's version: runtime/unkernel.js in repos/joos) ----
  // Suspend: wait for the disk's queue, raise IRQ 8; the kernel parks every task (all their state is in guest memory)
  // and calls wasm_snapshot_point with a bitmap of free pages. There the non-free, non-zero pages are copied in runs,
  // and the guest is frozen: every later wait never returns and disk requests never complete, so the disk stays as
  // the snapshot saw it. Then the disk's dirty chunks and the snapshot (database snapshotDb(N): { header, runs }) are
  // saved and the machine's lock let go. Resume (opening a suspended machine): instantiate, zero the memory, copy the
  // runs in, clear the IRQ word, continue the monotonic clock, enter kw_resume (every task restarts on a fresh stack;
  // the kernel steps the realtime clock and reseeds its RNG). The snapshot is deleted once resumed.
  const IRQ_SNAPSHOT = 8
  let snapshotPending = false, suspended = false
  const kernelBanner = () => { const p = Number(ex.linux_banner.value); const b = u8.slice(p, p + 256); const z = b.indexOf(0); return decoder.decode(b.subarray(0, z < 0 ? 256 : z)) }
  async function suspend () {
    if (exited || snapshotPending) return
    mark('suspend: waiting for disk requests in flight')
    while (blockPending) await blockQueue
    snapshotPending = true
    raise(IRQ_SNAPSHOT)
    wake()
    mark('suspend: parking the guest')
  }

  function snapshotPoint (result, blocker, freeMap, freeBits) {
    if (!snapshotPending) return -16 // EBUSY: nobody asked
    snapshotPending = false
    if (result) {
      const b = u8.slice(blocker, blocker + 64), z = b.indexOf(0)
      mark(`suspend failed: errno ${-result}, ${decoder.decode(b.subarray(0, z < 0 ? 64 : z))} did not park; the machine runs on`)
      post({ t: 'suspend-failed' })
      return 0
    }
    const size = memory.buffer.byteLength, pages = Math.floor(size / 4096), bits = Math.min(freeBits, pages)
    const words = new Uint32Array(memory.buffer, 0, Math.floor(size / 4))
    const zeroPage = p => { for (let i = p * 1024, e = i + 1024; i < e; i++) if (words[i] !== 0) return false; return true }
    const runs = []
    let run = -1, bytes = 0, free = 0, zero = 0
    const flush = end => { if (run < 0) return; runs.push({ page: run, data: u8.slice(run * 4096, end * 4096).buffer }); bytes += (end - run) * 4096; run = -1 }
    for (let p = 0; p < pages; p++) {
      if (p < bits && freeMap && (u8[freeMap + (p >> 3)] & (1 << (p & 7)))) { free++; flush(p) }
      else if (zeroPage(p)) { zero++; flush(p) }
      else if (run < 0) run = p
    }
    flush(pages)
    const header = { version: 1, cpus, banner: kernelBanner(), memoryBytes: size, monotonicNs: monoNs(), saved: new Date().toISOString() }
    if (jit?.stats.compiled) mark(jit.summary())
    suspended = true
    exited = true // the guest stops at its next wait
    for (const w of workers) w.terminate() // the other CPUs: held in their idle loops
    const mib = n => (n / 1048576).toFixed(1)
    mark(`suspend: ${mib(bytes)} of ${mib(size)} MiB copied (${mib(free * 4096)} free, ${mib(zero * 4096)} zero), saving`)
    ;(async () => {
      if (disk) await diskPersist(true)
      const db = await openSnapshots()
      const t = db.transaction('state', 'readwrite', { durability: 'strict' })
      t.objectStore('state').put({ header, runs }, 'snapshot')
      await txDone(t)
      db.close()
      post({ t: 'suspended', saved: header.saved }) // the page ends this worker
    })().catch(e => mark(`suspend: saving failed: ${e}; the machine is stopped, its disk as it was`))
    return 0
  }

  // Called after instantiate with a saved snapshot; false: boot instead (the reason marked).
  function restoreSnapshot ({ header, runs }) {
    if (header.version !== 1 || header.memoryBytes !== memory.buffer.byteLength) {
      mark(`resume: the snapshot is for ${header.memoryBytes / 1048576} MiB, this machine has ${mem}: booting instead (snapshot discarded)`)
      forgetSnapshot()
      return false
    }
    if (header.banner !== kernelBanner()) {
      mark(`resume: the snapshot was taken with another kernel build: booting instead (snapshot discarded)\n  ${header.banner.trim()}`)
      forgetSnapshot()
      return false
    }
    u8.fill(0) // instantiation wrote the kernel's data segments: the snapshot's zero and free pages must read as zero
    let bytes = 0
    for (const r of runs) { u8.set(new Uint8Array(r.data), r.page * 4096); bytes += r.data.byteLength }
    Atomics.store(i32, irqAddr >> 2, 0) // requests raised before the snapshot are gone
    monoOffset = header.monotonicNs - monoNs()
    mark(`resume: ${(bytes / 1048576).toFixed(1)} MiB copied in; press a key in the terminal`)
    return true
  }

  // ---- boot ----

  let resumed = false
  const instance = await WebAssembly.instantiate(module, { env: { memory }, unkernel, wasi_snapshot_preview1: wasi })
  ex = instance.exports
  irqAddr = Number(ex.wasm_host_irqs.value)
  jit?.attach(ex)
  retFromFork = WebAssembly.promising(ex.ret_from_fork)
  resumed = !!saved && restoreSnapshot(saved)
  if (resumed) {
    raise(IRQ_CONSOLE) // the window may have another size now
    mark(`instantiated (${mem} MiB), resuming the snapshot of ${saved.header.saved}`)
    WebAssembly.promising(ex.kw_resume)().then(() => finish(255, 'kw_resume returned'), onTrap)
    forgetSnapshot().catch(e => mark(`suspend: could not delete the used snapshot: ${e}`)) // the disk moves on from here
  } else {
    mark(`instantiated (${mem} MiB, cmdline "${CMDLINE}")`)
    mark('_start')
    WebAssembly.promising(ex._start)().then(() => finish(255, '_start returned'), onTrap)
  }
  on.suspend = () => suspend().catch(e => { mark(`suspend: ${e}`); post({ t: 'suspend-failed' }) })
  post({ t: 'started' })
}
