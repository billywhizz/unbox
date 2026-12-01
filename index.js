// host2.js: host.js (kept as the reference) with pluggable network backends (also ?net=mesh: net-mesh.js, peer-to-peer
// WireGuard over WebRTC, [&stun=stun:HOST:PORT] [&exit=wg: + the default route via wgr0]): ?net=tap (net-frames.js, Ethernet frames
// over a WebSocket to a TAP on the sandbox) or ?net=wg (net-wg.js, WireGuard in the page: sanstun in wasm, ciphertext
// over a WebSocket to the relay and on to kernel WireGuard). ?relay=ws://HOST:PORT (default: this page's host, 8096).
//
// Browser sanity check: our unkernel host (repos/joos/runtime/unkernel.js) ported
// to a page. Same imports: WASI preview 1 subset (console, clocks, random, argv,
// the initrd as the file "initrd"), JSPI task switching, every device stubbed.
// Differences from the lo host: poll_oneoff and sched_yield can't block the
// page, so they suspend (JSPI) and resume on a timer or a key; output goes to
// a <pre> with escape sequences stripped. Files: kernel.wasm, initrd.cpio.
//
// A page can bring its own terminal (xterm.html): it sets globalThis.unkernelConsole =
// { write (bytes), attach ({ input (string), resize (cols, rows) }) } before loading this module.
// write() gets the console bytes raw (a copy); attach() is called once the host can take input,
// and resize() becomes the kernel's console size (wasm_driver_console_size: rows << 16 | cols;
// hvc_wasm picks it up on the console IRQ and the foreground process gets SIGWINCH).

const ext = globalThis.unkernelConsole ?? null
const term = document.getElementById('term')
const statusEl = document.getElementById('status')
const t0 = performance.now()
const marks = []
const logger = {
  error: e => console.error(e),
  log: msg => {
    statusEl.textContent = msg
  }
}
//const mark = name => { marks.push(`${(performance.now() - t0).toFixed(1).padStart(8)} ms  ${name}`); statusEl.textContent = marks.join('\n') }
const mark = name => { marks.push(`${(performance.now() - t0).toFixed(1).padStart(8)} ms  ${name}`); logger.log(marks.join('\n')) }
//const fail = msg => { statusEl.classList.remove('hidden'); statusEl.textContent = `${marks.join('\n')}\nERROR: ${msg}`; throw new Error(msg) }
const fail = msg => { logger.error(msg); throw new Error(msg) }
// Anything that escapes (a throw in module code, a rejected promise) goes to the status line too.
//const showError = e => { statusEl.classList.remove('hidden'); statusEl.textContent =`${marks.join('\n')}\nERROR: ${e?.stack ?? e?.message ?? e}` }
const showError = e => { logger.log(`${marks.join('\n')}\nERROR: ${e?.stack ?? e?.message ?? e}`) }
window.addEventListener('error', e => showError(e.error ?? e.message))
window.addEventListener('unhandledrejection', e => showError(e.reason))

if (typeof WebAssembly.Suspending !== 'function' || typeof WebAssembly.promising !== 'function')
  fail('this browser has no JSPI (WebAssembly.Suspending / promising)')

const params = new URLSearchParams(location.search)
const MEM_MIB = Number(params.get('mem') ?? 64)
// The kernel's default command line is its custom section unkernel.cmdline (the build puts joos init's
// settings there); quiet is added. ?cmdline= replaces it, ?append= adds to it.
let CMDLINE = params.get('cmdline')

// ---- memory, before the compile ----
// Allocated first: after a streaming compile Chrome failed it with "WebAssembly.Memory(): could not allocate
// memory" (2026-11-28; a 32-bit wasm memory reserves GiBs of address space for its guards, and the tab's budget
// for that is limited). unkernel's lowered kernel takes a 32-bit memory; a memory64 kernel gets a new one below.
const pages = MEM_MIB * 16
function newMemory (memory64) {
  const desc = memory64 ? { initial: BigInt(pages), maximum: BigInt(pages), address: 'i64' } : { initial: pages, maximum: pages }
  try { return new WebAssembly.Memory(desc) } catch (e) { mark(`memory allocation failed once: ${e.message}`); return null }
}
// ?kernel=<file> loads another kernel (kernel64.wasm: our wasm64 build, memory64; a name ending in 64.wasm gets a
// memory64 memory up front instead of a 32-bit one first: every wasm memory reserves address space).
const KERNEL = (params.get('kernel') ?? 'kernel.wasm').replace(/[^\w.-]/g, '')
const WANT64 = /64\.wasm$/.test(KERNEL)
let memory = newMemory(WANT64)
if (!memory) { await new Promise(r => setTimeout(r, 0)); memory = newMemory(WANT64) }
if (!memory) fail('could not allocate the guest memory')
mark(`memory allocated (${MEM_MIB} MiB${WANT64 ? ', memory64' : ''})`)

// ---- network: ?net=tap | wg (1 = tap), pluggable backends ----
// A backend's connect({ url, onFrame, log }) resolves to { ip, gw, send(frame), stats, close() }: send() takes one
// Ethernet frame from the guest, onFrame(frame) gets one for it. net-frames.js: frames to a TAP on the sandbox
// (tools/unkernel-relay.js /tap). net-wg.js: WireGuard in the page (relay /wg, kernel WireGuard wgr0 on the sandbox).
// Connected while the kernel loads; the boot waits for it (joos_ip/joos_gw go on the command line).
const NET = params.get('net') === '1' ? 'tap' : params.get('net')
const RELAY = (params.get('relay') ?? `ws://${location.hostname}:8096`).replace(/\/+$/, '')
const rxq = [] // frames for the guest it hasn't taken yet
let net = null, onFrame = null
const rxStats = { queued: 0, dropped: 0 }
function deliver (f) {
  if (rxq.length > 1024) { rxStats.dropped++; return }
  rxq.push(f); rxStats.queued++
  onFrame?.() // set once the IRQ state exists; frames before that wait in rxq
}
const netReady = NET && (async () => {
  if (NET === 'wg') {
    const [{ connect }, module] = await Promise.all([import('./net-wg.js'), WebAssembly.compileStreaming(fetch('sanstun.wasm'))])
    return connect({ url: `${RELAY}/wg`, module, onFrame: deliver, log: mark })
  }
  if (NET === 'mesh') { // peer to peer: WireGuard over WebRTC data channels, the relay only for signaling
    const [{ connect }, module] = await Promise.all([import('./net-mesh.js'), WebAssembly.compileStreaming(fetch('sanstun.wasm'))])
    const iceServers = params.getAll('stun').map(urls => ({ urls }))
    return connect({ url: `${RELAY}/mesh`, module, onFrame: deliver, log: mark, iceServers, exit: params.get('exit') }) // ?exit=wg: + wgr0
  }
  if (NET === 'tap') {
    const { connect } = await import('./net-frames.js')
    return connect({ url: `${RELAY}/tap`, onFrame: deliver, log: mark })
  }
  throw new Error(`?net=${NET}: use tap (or 1), wg or mesh`)
})()

// ---- disk: ?disk=SIZE (e.g. 1G, 512M) [&machine=ID] ----
// One kwblk disk (wda, mounted on /root by joos init; joos_disk_format=1 formats a blank one on first boot), kept
// in IndexedDB per machine: database `unkernel-machine-<ID>`, store `chunks` (64 KiB chunks keyed by index; a
// missing chunk reads as zeros, an all-zero one is deleted), store `meta` ({ size, created }). Without ?machine= the
// page makes a new ID and puts it in the URL, so a reload is the same machine and a new tab a new one. A Web Lock
// per machine keeps a second tab off the same disk. Disk size is fixed when the machine is made.
const DISK = params.get('disk')
const CHUNK = 65536
let machine = params.get('machine')
let disk = null // { db, size, cache: Map<index, Uint8Array>, dirty: Set<index>, stats }
const parseSize = s => { const m = /^(\d+)([KMG]?)$/i.exec(s ?? ''); return m ? Number(m[1]) * { '': 1, K: 1024, M: 1 << 20, G: 1 << 30 }[m[2].toUpperCase()] : NaN }
const idb = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
const txDone = t => new Promise((resolve, reject) => { t.oncomplete = () => resolve(); t.onerror = t.onabort = () => reject(t.error) })
const diskReady = DISK && (async () => {
  if (!machine) {
    // (crypto.randomUUID and navigator.locks exist only in secure contexts; http://172.16.0.2 isn't one)
    machine = [...crypto.getRandomValues(new Uint8Array(4))].map(b => b.toString(16).padStart(2, '0')).join('')
    params.set('machine', machine)
    history.replaceState(null, '', `${location.pathname}?${params}`)
  }
  if (!/^[\w-]{1,64}$/.test(machine)) throw new Error(`bad machine id "${machine}"`)
  // One tab per machine: a Web Lock held until the page goes away, or (no navigator.locks: not a secure context)
  // a BroadcastChannel question every tab of this origin answers for the machine it runs.
  let locked
  if (navigator.locks) {
    locked = await new Promise(resolve => navigator.locks.request(`unkernel-machine-${machine}`, { ifAvailable: true },
      lock => { resolve(!!lock); return lock ? new Promise(() => {}) : undefined }))
  } else {
    const bc = new BroadcastChannel('unkernel-machines')
    locked = await new Promise(resolve => {
      const t = setTimeout(() => resolve(true), 250)
      bc.onmessage = e => { if (e.data?.have === machine) { clearTimeout(t); resolve(false) } }
      bc.postMessage({ ask: machine })
    })
    if (locked) bc.onmessage = e => { if (e.data?.ask === machine) bc.postMessage({ have: machine }) }
  }
  if (!locked) throw new Error(`machine ${machine} is already running in another tab`)
  const open = indexedDB.open(`unkernel-machine-${machine}`, 1)
  open.onupgradeneeded = () => { open.result.createObjectStore('chunks'); open.result.createObjectStore('meta') }
  const db = await idb(open)
  let meta = await idb(db.transaction('meta').objectStore('meta').get('disk'))
  if (!meta) {
    const size = parseSize(DISK)
    if (!(size >= 1 << 20) || size % CHUNK) throw new Error(`?disk=${DISK}: a size of at least 1M, a multiple of 64K (e.g. 1G)`)
    meta = { size, created: new Date().toISOString() }
    const t = db.transaction('meta', 'readwrite'); t.objectStore('meta').put(meta, 'disk'); await txDone(t)
  }
  disk = { db, size: meta.size, created: meta.created, fresh: false, cache: new Map(), dirty: new Set(), timer: null,
    stats: { reads: 0, writes: 0, flushes: 0, loaded: 0, stored: 0 } }
  return disk
})()

// ---- load ----

// compileStreaming on a cacheable response (the server sends an ETag): Chrome
// keeps the module's optimized code in its own code cache, keyed on the HTTP
// cache entry, once enough of it has tiered up (a few seconds after a load).
// ?stream=0 compiles from bytes instead (never cached), for comparison.
const STREAM = params.get('stream') !== '0'
const [kernelResp, initrdResp] = await Promise.all([fetch(KERNEL), fetch('initrd.cpio')])
if (!kernelResp.ok || !initrdResp.ok) fail(`fetch failed: ${KERNEL} ${kernelResp.status}, initrd.cpio ${initrdResp.status}`)
const kernelCopy = kernelResp.clone() // the import types are read from the bytes
const [module, bytes, initrd] = await Promise.all([
  STREAM ? WebAssembly.compileStreaming(kernelResp) : kernelResp.arrayBuffer().then(b => WebAssembly.compile(b)),
  kernelCopy.arrayBuffer().then(b => new Uint8Array(b)),
  initrdResp.arrayBuffer().then(b => new Uint8Array(b)),
])
mark(`fetched + compiled (${STREAM ? 'compileStreaming' : 'compile(bytes)'}): kernel ${(bytes.length / 1048576).toFixed(1)} MiB, initrd ${(initrd.length / 1048576).toFixed(1)} MiB`)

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
if (CMDLINE === null) {
  const s = WebAssembly.Module.customSections(module, 'unkernel.cmdline')
  CMDLINE = appendArg(s.length ? new TextDecoder().decode(new Uint8Array(s[0])) : 'console=hvc0 rdinit=/init', 'quiet')
}
if (params.get('append')) CMDLINE = appendArg(CMDLINE, params.get('append'))
// As the lo host's --tap: joos init configures eth0, and the program starts through /bin/kwnet-offload (every
// backend needs kwnet's TSO/SG/checksum offloads off: a TAP passes frames as they are, and net-wg.js encrypts each
// IP packet as it is).
if (netReady) {
  try { net = await netReady } catch (e) { fail(e.message) }
  mark(`network (${NET}): guest ${net.ip} gw ${net.gw}`)
  CMDLINE = appendArg(CMDLINE, `joos_ip=${net.ip} joos_gw=${net.gw}`)
  const i = CMDLINE.indexOf(' -- '), argc = /(^| )joos_argc=(\d+)/.exec(CMDLINE)
  if (i >= 0 && argc) CMDLINE = `${CMDLINE.slice(0, i).replace(/(^| )joos_argc=\d+/, `$1joos_argc=${Number(argc[2]) + 2}`)} -- /bin/kwnet-offload eth0${CMDLINE.slice(i + 3)}`
  else mark('network: no "joos_argc=N -- PROGRAM" on the command line; kwnet offloads stay on')
}
if (diskReady) {
  try { await diskReady } catch (e) { fail(e.message) }
  mark(`disk: machine ${machine}, ${(disk.size / 1048576).toFixed(0)} MiB in IndexedDB (made ${disk.created})`)
  CMDLINE = appendArg(CMDLINE, 'joos_disk=wda joos_disk_format=1')
}

if (memImport.memory64 && !WANT64) { memory = newMemory(true); if (!memory) fail('could not allocate a memory64 guest memory') }
if (!memImport.memory64 && WANT64) fail(`${KERNEL} imports a 32-bit memory: rename it (names ending in 64.wasm get memory64)`)
const u8 = new Uint8Array(memory.buffer)
const dv = new DataView(memory.buffer)

// ---- console ----

const decoder = new TextDecoder()
const encoder = new TextEncoder()
let outText = ''
let escape = '' // an escape sequence being skipped
function consoleWrite (p, len) {
  if (ext) { ext.write(u8.slice(p, p + len)); return }
  const s =decoder.decode(u8.subarray(p, p + len), { stream: true })
  for (const c of s) {
    if (escape) { escape += c; if (escape.length > 1 && /[A-Za-z~]/.test(c) && !(escape.length === 2 && c === '[')) escape = ''; continue }
    if (c === '\x1b') { escape = c; continue }
    if (c === '\r') continue
    if (c === '\b') { outText = outText.slice(0, -1); continue }
    if (c === '\x07') continue
    outText += c
  }
  if (outText.length > 200000) outText = outText.slice(-150000)
  term.textContent = outText
  term.scrollTop = term.scrollHeight
}

const input = []
function pushInput (s) { for (const b of encoder.encode(s)) input.push(b); raise(IRQ_CONSOLE); wake() }
if (!ext) {
  term.addEventListener('keydown', e => {
    const keys = { Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: '\x1b', ArrowUp: '\x1b[A', ArrowDown: '\x1b[B', ArrowRight: '\x1b[C', ArrowLeft: '\x1b[D' }
    let s = null
    if (e.ctrlKey && e.key.length === 1) s = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) & 0x1f)
    else if (keys[e.key]) s = keys[e.key]
    else if (e.key.length === 1 && !e.metaKey) s = e.key
    if (s !== null) { e.preventDefault(); pushInput(s) }
  })
  term.addEventListener('paste', e => { e.preventDefault(); pushInput(e.clipboardData.getData('text')) })
  term.focus()
}

// ---- kernel state shared with the host ----

const IRQ_CONSOLE = 1
const IRQ_NET = 2
let irqAddr = 0
function raise (bit) { if (irqAddr) dv.setUint32(irqAddr, dv.getUint32(irqAddr, true) | (1 << bit), true) }
let idleWake = null
onFrame = () => { raise(IRQ_NET); wake() }
function wake () { const w = idleWake; idleWake = null; if (w) w() }
// The console size the kernel reads (rows << 16 | cols; 0 = unknown, the tty keeps its default).
let consoleSize = 0
function setConsoleSize (cols, rows) {
  const size = ((Math.min(rows, 0xffff) << 16) | Math.min(cols, 0xffff)) >>> 0
  if (!cols || !rows || size === consoleSize) return
  consoleSize = size
  raise(IRQ_CONSOLE)
  wake()
}
if (ext) ext.attach({ input: pushInput, resize: setConsoleSize })
let exited = false, switches = 0, firstOutput = false
function finish (code, why) {
  if (exited) return
  exited = true
  mark(`exit ${code} (${why}), ${switches} task switches`)
  if (disk) {
    const s = disk.stats
    diskPersist(true).then(() => mark(`disk ${machine}: ${s.reads} reads, ${s.writes} writes, ${s.flushes} flushes; ${s.loaded} chunks loaded, ${s.stored} stored`),
      e => mark(`disk ${machine}: final write failed: ${e}`))
  }
}

// ---- WASI preview 1 ----

const E = { SUCCESS: 0, AGAIN: 6, BADF: 8, INVAL: 28, NOENT: 44, ROFS: 69 }
const args = ['vmlinux', CMDLINE].map(a => encoder.encode(`${a}\0`))
const fds = new Map([[0, { type: 'stdin' }], [1, { type: 'stdout' }], [2, { type: 'stderr' }],
  [3, { type: 'dir', name: encoder.encode('/'), files: new Map([['initrd', initrd]]) }]])
let stderrText = ''
const monoNs = () => Math.round((performance.now() - t0) * 1e6)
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
      if (fd === 1) { if (!firstOutput) { firstOutput = true; mark('first console byte') } consoleWrite(p, len) }
      else if (fd === 2) stderrText = (stderrText + decoder.decode(u8.subarray(p, p + len))).slice(-4096)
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
    const nm = decoder.decode(u8.subarray(path, path + pathLen)).replace(/^(\.?\/)+/, '')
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
    })
  }),
  // Let the page run while the guest is busy.
  sched_yield: new WebAssembly.Suspending(() => exited ? never() : new Promise(r => setTimeout(() => r(E.SUCCESS), 0))),
  proc_exit: new WebAssembly.Suspending(code => {
    finish(code, ['power off', 'halt', 'restart'][code] ?? (code === 253 ? `panic: ${stderrText}` : 'proc_exit'))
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

const unkernel = {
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
  wasm_snapshot_point: () => 0,
  wasm_dump_stacktrace (buf) { u8[Number(buf)] = 0 },
  wasm_driver_console_size: () => consoleSize,
  kw_host_jit_caps: () => 0,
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
    net.send(u8.subarray(buf, buf + len)) // a backend copies what it keeps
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
// whatever is dirty goes to IndexedDB when the tab is hidden or closed (best effort: nothing can wait there)
addEventListener('pagehide', () => { if (disk) diskPersist(false) })
addEventListener('visibilitychange', () => { if (disk && document.visibilityState === 'hidden') diskPersist(false) })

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

// ---- boot ----

const instance = await WebAssembly.instantiate(module, { env: { memory }, unkernel, wasi_snapshot_preview1: wasi })
mark(`instantiated (${MEM_MIB} MiB, cmdline "${CMDLINE}")`)
const ex = instance.exports
irqAddr = Number(ex.wasm_host_irqs.value)
retFromFork = WebAssembly.promising(ex.ret_from_fork)
mark('_start')
WebAssembly.promising(ex._start)().then(() => finish(255, '_start returned'), onTrap)
