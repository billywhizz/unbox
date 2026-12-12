// machine.js: one unbox machine in this tab (machine.html?n=N[&peer=<id>.<n>...][&relay=wss://...][&cmdline=|&append=]).
//
// The page's side: the terminal, the status bar and log, this browser's identity, the machine's lock, knocks, and the
// network (net-p2p.js: WebRTC only exists on the page). The kernel (a Linux built to wasm, with an aarch64 CPU emulator)
// and the rest of its host run in a Web Worker, kernel.js, which also has the messages between the two. The machine's
// settings (name, memory, disk) come from the landing page's registry (identity.js).
//
// The console is xterm.js (machine.html sets globalThis.unkernelConsole = { write (bytes, drawn), attach ({ input (string),
// resize (cols, rows) }) } before loading this module; drawn() is called once the bytes are on the screen); the window
// size becomes the kernel's console size (the foreground process gets SIGWINCH).
import { identity, machine as machineRecord, disk as diskRecord, relayUrl, shareLink, setting, setKnocked, parseAddr, MACHINES, short } from './identity.js'
import { consoleReader, shown } from './console.js'
import { isolate } from './isolate.js'

const ext = globalThis.unkernelConsole
// ---- the status bar (one line) and the log overlay ----
const $ = id => document.getElementById(id)
const logEl = $('log'), logButton = $('b-log'), lastEl = $('b-last')
const t0 = performance.now()
const mark = (name, at = performance.now()) => {
  const line = document.createElement('div')
  line.textContent = `${(at - t0).toFixed(1).padStart(8)} ms  ${name}`
  const err = name.startsWith('ERROR')
  if (err) { line.className = 'err'; if (logEl.hidden) logButton.classList.add('alert') }
  const end = logEl.scrollTop + logEl.clientHeight >= logEl.scrollHeight - 4
  logEl.append(line)
  if (end) logEl.scrollTop = logEl.scrollHeight
  lastEl.textContent = name.split('\n')[0]
  lastEl.title = name
}
function showLog (show) {
  logEl.hidden = !show
  logButton.classList.toggle('open', show)
  if (show) { logButton.classList.remove('alert'); logEl.scrollTop = logEl.scrollHeight } else ext.focus?.()
}
logButton.onclick = () => showLog(logEl.hidden)
lastEl.onclick = () => showLog(true)
addEventListener('keydown', e => { if (e.key === 'Escape' && !logEl.hidden) showLog(false) })
const setState = (cls, what) => { $('b-state').className = cls; $('b-state').title = `machine: ${what}` }
const clock = () => { $('b-clock').textContent = new Date().toTimeString().slice(0, 8) }
clock(); setInterval(clock, 1000)
const fail = msg => { mark(`ERROR: ${msg}`); setState('st-exit', 'failed'); throw new Error(msg) }
// Anything that escapes (a throw in module code, a rejected promise) goes to the status too.
window.addEventListener('error', e => mark(`ERROR: ${e.error?.stack ?? e.message}`))
window.addEventListener('unhandledrejection', e => mark(`ERROR: ${e.reason?.stack ?? e.reason}`))

// A peer knocks on this machine and the allow-list doesn't know it. Resolves 'allow', 'block' or 'ignore'.
function askUser ({ addr, ip }) {
  return new Promise(resolve => {
    const bar = document.createElement('div')
    bar.className = 'ask'
    bar.textContent = `${short(addr)} (${ip}) wants to connect to this machine `
    for (const answer of ['allow', 'block', 'ignore']) {
      const button = document.createElement('button')
      button.textContent = answer
      button.onclick = () => { bar.remove(); resolve(answer) }
      bar.append(button)
    }
    document.body.append(bar)
  })
}

await isolate() // may reload the page, once
if (typeof WebAssembly.Suspending !== 'function' || typeof WebAssembly.promising !== 'function')
  fail('this browser has no JSPI (WebAssembly.Suspending / promising): use a recent Chrome')

// ---- which machine: ?n=, registered on the landing page; this browser's identity ----
const params = new URLSearchParams(location.search)
const N = Number(params.get('n') ?? 0)
const home = () => { location.replace(`./${location.search}`) } // the landing page, with the same parameters
const me = await identity()
if (!me) { home(); throw new Error('no identity yet') }
const machine = Number.isInteger(N) && N >= 0 && N < MACHINES ? await machineRecord(N) : null
if (!machine) { home(); throw new Error(`no machine ${N}`) }
document.title = `${machine.name} - unbox`
$('b-name').textContent = machine.name
// One tab per machine: a Web Lock held until the tab goes away (the landing page lists the held ones as running).
let releaseLock = () => {} // a suspended machine lets go, so another tab can resume it
const mine = await new Promise(resolve => navigator.locks.request(`unbox-machine-${N}`, { ifAvailable: true },
  lock => { resolve(!!lock); return lock ? new Promise(r => { releaseLock = r }) : undefined }))
if (!mine) fail(`${machine.name} is already running in another tab`)

// ---- the kernel, in its worker (kernel.js) ----
const diskRec = machine.disk ? await diskRecord(machine.disk) : null
if (machine.disk && !diskRec) mark(`disk: the attached disk (${machine.disk}) is gone: booting without one`)
// Several CPUs share the guest's memory, which browsers allow only a cross-origin isolated page to do (isolate.js).
let cpus = machine.cpus ?? 1
if (cpus > 1 && !globalThis.crossOriginIsolated) { mark(`this page isn't cross-origin isolated (no service worker?): 1 CPU instead of ${cpus}`); cpus = 1 }
const kernel = new Worker(new URL('./kernel-worker.js', import.meta.url), { type: 'module', name: `unbox ${machine.name}` })
const suspendButton = $('suspend')
let diskBusy = false // for the activity light
let con = null // several CPUs: the console's shared state (console.js)
const fromKernel = {
  log: m => mark(m.text, m.at - performance.timeOrigin),
  state: m => setState(m.cls, m.what),
  out: consoleReader(bytes => { const n = bytes.length; ext.write(bytes, () => con ? shown(con, n) : kernel.postMessage({ t: 'shown', n })) }),
  con: m => { con = m.con },
  cpu: m => { m.port.onmessage = e => fromKernel.out(e.data) }, // another CPU's console output
  frame: m => net?.send(m.f),
  disk: () => { diskBusy = true },
  started: () => { suspendButton.hidden = false },
  'suspend-failed': () => { suspendButton.disabled = false },
  done: () => { kernel.terminate(); suspendButton.hidden = true }, // powered off: the guest's memory goes
  suspended: async m => {
    kernel.terminate()
    // the peers this machine knocked on: knocked on again when it resumes (the other side only answers knocks). Saved
    // before the lock goes, so a tab that resumes it reads them.
    const knocked = net?.knocked() ?? []
    net?.close()
    await setKnocked(N, knocked).catch(e => mark(`ERROR: saving the knocked peers: ${e}`))
    releaseLock()
    setState('st-sleep', 'suspended')
    mark(`suspended (${m.saved}): resume brings it back (so does reloading this tab or opening it from the landing page).`)
    // the toggle: resuming is loading the page again (it finds the snapshot)
    suspendButton.textContent = '▶ resume'
    suspendButton.title = 'resume this machine from its saved state'
    suspendButton.onclick = () => location.reload()
    suspendButton.disabled = false
  }
}
kernel.onmessage = e => fromKernel[e.data.t](e.data)
kernel.onerror = e => { mark(`ERROR: kernel worker: ${e.message ?? 'failed to start'}`); setState('st-exit', 'failed') }
kernel.postMessage({ t: 'boot', n: N, name: machine.name, mem: machine.mem, cpus, disk: diskRec,
  cmdline: params.get('cmdline'), append: params.get('append'), jit: params.get('jit') !== '0' }) // ?jit=0: interpret everything
suspendButton.onclick = () => { suspendButton.disabled = true; kernel.postMessage({ t: 'suspend' }) }
ext.attach({ input: s => kernel.postMessage({ t: 'input', s }), resize: (cols, rows) => kernel.postMessage({ t: 'size', cols, rows }) })
// the disk's unsaved chunks go to IndexedDB when the tab is hidden or closed
addEventListener('pagehide', () => kernel.postMessage({ t: 'hidden' }))
addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') kernel.postMessage({ t: 'hidden' }) })

// ---- network: net-p2p.js over the relay ----
// A backend's connect() resolves to { ip, gw, send(frame), stats, close() }: send() takes one Ethernet frame from the
// guest, onFrame(frame) gets one for it (its buffer moves to the worker). Connected while the kernel loads; if the relay
// can't be reached the machine boots without a network.
let net = null
const RELAY = await relayUrl(params)
const netReady = (async () => {
  const [{ connect }, module] = await Promise.all([import('./net-p2p.js'), WebAssembly.compileStreaming(fetch('sanstun.wasm'))])
  // an exit (exit.js) for everything that isn't another machine: ?exit=<address>, else the landing page's address,
  // else the one the relay announces (relay.js --exit) unless the landing page turned that off. Other machines go through
  // the exit when there's no direct link only if ?exitmesh=1 or the landing page says so (default: no)
  const exit = params.get('exit') || await setting('exit')
  if (exit && !parseAddr(exit)) mark(`exit: not a machine address: ${exit}`)
  const c = await connect({ relay: RELAY, module, me, n: N, onFrame: f => kernel.postMessage({ t: 'frame', f }, [f.buffer]), log: mark, ask: askUser,
    iceServers: params.getAll('stun').map(urls => ({ urls })), exit: parseAddr(exit) ? exit : null,
    relayExit: (await setting('relayExit')) !== false,
    exitMesh: params.has('exitmesh') ? params.get('exitmesh') !== '0' : (await setting('exitMesh')) === true })
  net = c
  mark(`this machine: ${c.addr}\nothers connect with: ${shareLink(c.addr, RELAY)}`)
  for (const a of params.getAll('peer')) c.knock(a)
  // knocked on before a suspend (if the snapshot is discarded and the machine boots instead, still the peers it wanted)
  if (machine.knocked?.length) {
    mark(`knocking again on the ${machine.knocked.length} peer${machine.knocked.length === 1 ? '' : 's'} this machine knocked on before it was suspended`)
    for (const a of machine.knocked) c.knock(a)
    setKnocked(N, null).catch(e => mark(`ERROR: clearing the knocked peers: ${e}`))
  }
  // Knocks from elsewhere: the landing page ("connect" with this machine running) over a BroadcastChannel, and the
  // "connect to" field (a shared link or a bare <id>.<n>).
  const bc = new BroadcastChannel('unbox')
  bc.onmessage = e => {
    if (e.data?.type !== 'knock' || e.data.n !== N) return
    c.knock(e.data.peer)
    bc.postMessage({ type: 'knocking', n: N, peer: e.data.peer })
  }
  const field = $('connect-to'), connectButton = $('b-connect')
  connectButton.hidden = false
  const showField = show => { field.hidden = !show; connectButton.classList.toggle('open', show); if (show) field.focus(); else ext.focus?.() }
  connectButton.onclick = () => showField(field.hidden)
  field.addEventListener('keydown', e => {
    if (e.key === 'Escape') { field.value = ''; showField(false); return }
    if (e.key !== 'Enter') return
    const v = field.value.trim()
    let peer = v
    try { peer = new URL(v).searchParams.get('peer') ?? v } catch {}
    field.value = ''
    if (peer) c.knock(peer)
    showField(false)
  })
  return c
})()

// The boot waits for this answer: the guest's address is on the kernel command line.
netReady.then(c => kernel.postMessage({ t: 'net', net: { ip: c.ip, gw: c.gw } }),
  e => { mark(`no network: ${e.message}`); kernel.postMessage({ t: 'net', net: null }) })

// activity lights: on for one tick when a counter moved
let seen = { tx: 0, rx: 0 }
setInterval(() => {
  const now = { tx: net?.stats.tx ?? 0, rx: net?.stats.rx ?? 0 }
  $('b-tx').className = now.tx !== seen.tx ? 'on-tx' : 'off'
  $('b-rx').className = now.rx !== seen.rx ? 'on-rx' : 'off'
  $('b-disk').className = diskBusy ? 'on-disk' : 'off'
  diskBusy = false
  seen = now
  if (net) {
    let n = 0
    for (const p of net.peers.values()) if (p.established) n++
    $('b-peers').textContent = `${n} peer${n === 1 ? '' : 's'}`
  }
}, 200)
