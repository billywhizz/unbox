// The kernel in a thread of its own, as in the browser (kernel.js in a worker): the page's thread stays free while the
// guest is busy, network frames cross both ways, a flood of console output is held back while the terminal is behind, and ^C gets through to it.
// Node 26 (JSPI); the worker thread gets an in-memory IndexedDB and a fetch for this directory's files.
// With --cpus N the same on the SMP kernel (kernel-smp.wasm), every CPU in a thread of its own (cpu.js), and: all CPUs are
// there, their output comes in order, and suspend and resume.
//
//   node tests/worker-test.js [--cpus N] [--no-jit] [--speed]   (--speed: also how long the page's thread was held up, and
//        how much faster several CPUs are; only on an idle machine)
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads'
import { readFileSync } from 'node:fs'
import { extname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { consoleReader, shown } from '../console.js'

if (typeof WebAssembly.Suspending !== 'function') { console.log(`skipped: needs JSPI (Node 26), this is ${process.version}`); process.exit(0) }

// a worker's global scope: postMessage(message, transfer) and onmessage
const scopeOn = port => {
  const scope = { onmessage: null, postMessage: (m, transfer) => port.postMessage(m, transfer) }
  port.removeAllListeners('message')
  port.on('message', data => scope.onmessage?.({ data }))
  return scope
}
if (workerData?.role === 'cpu') {
  const { runCpu } = await import('../cpu.js')
  runCpu(scopeOn(parentPort))
} else if (workerData?.role === 'kernel') {
  const dir = fileURLToPath(new URL('..', import.meta.url))
  const { fakeIndexedDB } = await import('./fake-idb.js')
  globalThis.indexedDB = fakeIndexedDB()
  globalThis.fetch = async url => new Response(readFileSync(`${dir}${url}`), { headers: { 'content-type': extname(url) === '.wasm' ? 'application/wasm' : 'application/octet-stream' } })
  // the CPUs' workers, as threads
  globalThis.Worker = class {
    constructor () { this.w = new Worker(new URL(import.meta.url), { workerData: { role: 'cpu' } }) }
    set onmessage (f) { this.w.on('message', data => f({ data })) }
    set onerror (f) { this.w.on('error', f) }
    postMessage (m, transfer) { this.w.postMessage(m, transfer) }
    terminate () { this.w.terminate() }
  }
  const { runKernel } = await import('../kernel.js')
  // 'again': a new page for the same machine (the IndexedDB is in this thread, so the thread stays)
  const start = () => {
    const scope = scopeOn(parentPort)
    runKernel(scope)
    parentPort.on('message', m => { if (m === 'again') start() })
  }
  start()
} else {
  const option = name => { const i = process.argv.indexOf(name); return i < 0 ? null : process.argv[i + 1] }
  const CPUS = Number(option('--cpus') ?? 1), JIT = !process.argv.includes('--no-jit'), SPEED = process.argv.includes('--speed')
  let out = '', log = '', passed = 0, done = false, suspended = false, con = null
  const check = (cond, what) => {
    if (!cond) { console.error(`FAIL: ${what}\n--- log ---\n${log}\n--- console (tail) ---\n${out.slice(-1500)}`); process.exit(1) }
    console.log(`ok ${++passed} - ${what}`)
  }
  setTimeout(() => check(false, 'timed out'), 180000).unref()
  const until = cond => new Promise(resolve => { const t = setInterval(() => { if (cond()) { clearInterval(t); resolve() } }, 5) })
  const dec = new TextDecoder()
  const kernel = new Worker(new URL(import.meta.url), { workerData: { role: 'kernel' } })
  // the terminal: draws at once, or (slow) nothing until told to
  let slow = false, held = 0, received = 0
  kernel.on('error', e => check(false, `worker error: ${e.stack}`))
  const drawn = n => con ? shown(con, n) : kernel.postMessage({ t: 'shown', n })
  const draw = bytes => {
    received += bytes.length
    out = (out + dec.decode(bytes, { stream: true })).slice(-200000)
    if (slow) held += bytes.length
    else drawn(bytes.length)
  }
  let read = consoleReader(draw)
  kernel.on('message', m => {
    if (m.t === 'log') log += `${m.text}\n`
    if (m.t === 'done') done = true
    if (m.t === 'suspended') suspended = true
    if (m.t === 'frame') { const r = answer(m.f); if (r) kernel.postMessage({ t: 'frame', f: r }, [r.buffer]) }
    if (m.t === 'con') con = m.con
    if (m.t === 'cpu') { const r = read; m.port.onmessage = e => r(e.data); m.port.unref() }
    if (m.t === 'out') read(m)
  })
  // the network: every address answers ARP and ping
  const MAC = [2, 0, 0, 0, 0, 1]
  function answer (f) {
    const r = f.slice()
    r.set(f.subarray(6, 12), 0); r.set(MAC, 6)
    if (f[12] === 8 && f[13] === 6 && f[21] === 1) { // ARP request -> reply
      r[21] = 2; r.set(MAC, 22); r.set(f.subarray(38, 42), 28); r.set(f.subarray(22, 32), 32)
      return r
    }
    if (f[12] === 8 && f[13] === 0 && f[23] === 1 && f[34] === 8) { // ICMP echo -> reply (the checksum: type 8 -> 0)
      r.set(f.subarray(30, 34), 26); r.set(f.subarray(26, 30), 30)
      r[34] = 0
      let sum = ((f[36] << 8) | f[37]) + 0x0800
      sum = (sum & 0xffff) + (sum >> 16)
      r[36] = sum >> 8; r[37] = sum & 0xff
      return r
    }
    return null
  }
  const type = s => kernel.postMessage({ t: 'input', s })
  const boot = (cols = 200, rows = 24) => {
    read = consoleReader(draw)
    kernel.postMessage({ t: 'boot', n: 0, name: 'test', mem: 128, cpus: CPUS, disk: null, cmdline: null, append: null, jit: JIT })
    kernel.postMessage({ t: 'size', cols, rows })
    kernel.postMessage({ t: 'net', net: { ip: '10.1.2.3', gw: '10.0.0.1' } })
  }
  boot()
  await until(() => /# $/.test(out))
  check(true, 'booted to a shell in a worker thread')

  type('ping -c 3 10.9.8.7\r')
  await until(() => /packet loss/.test(out))
  check(/ 3 packets received, 0% packet loss/.test(out), 'the guest pings through the page (frames both ways)')

  type('echo size=$(stty size | tr " " x)=\r')
  await until(() => /size=\d+x\d+=/.test(out))
  check(/size=24x200=/.test(out), 'the guest\'s terminal has the window\'s size from the start')

  // the longest this thread went without running a 5 ms timer while the guest computes
  let last = performance.now(), gap = 0
  const ticks = setInterval(() => { const now = performance.now(); gap = Math.max(gap, now - last); last = now }, 5)
  type('i=0; s=0; while [ $i -lt 20000 ]; do i=$((i+1)); s=$((s+i*3)); done; echo sum=$s\r')
  await until(() => /sum=600030000/.test(out))
  clearInterval(ticks)
  check(!SPEED || gap < 100, `${SPEED ? 'the page\'s thread stayed free while the guest was busy' : 'the guest computes'} (longest gap in the page's thread ${gap.toFixed(0)} ms)`)

  slow = true
  const before = received
  type('yes 0123456789012345678901234567890123456789\r')
  await new Promise(r => setTimeout(r, 3000))
  const flood = received - before
  check(flood > 200000 && flood < 4 << 20, `a terminal that draws nothing gets ${(flood / 1024).toFixed(0)} KiB of a flood, then the guest waits`)
  const at = received
  await new Promise(r => setTimeout(r, 500))
  // (an extra CPU waits at most a second at a time, to answer the others, and then writes for ~20 ms)
  const more = received - at
  check(CPUS > 1 ? more < 1 << 20 : more === 0, `and ${more ? `${(more / 1024).toFixed(0)} KiB` : 'nothing'} more in the next half second`)
  slow = false
  type('\x03')
  drawn(held)
  await until(() => /\^C[^]*# $/.test(out))
  type('echo after-$((40+2))\r')
  await until(() => /\nafter-42/.test(out))
  check(true, '^C stopped the flood and the shell works')

  if (CPUS > 1) {
    const run = async (cmd, re) => { const from = out.length; out += '\0'; type(`${cmd}\r`); await until(() => re.test(out.slice(out.lastIndexOf('\0')))); return out.slice(out.lastIndexOf('\0')) }
    const up = await run('sleep 1; echo cpus=$(grep -c ^processor /proc/cpuinfo)=', /cpus=\d+=/)
    check(up.includes(`cpus=${CPUS}=`), `the guest has ${CPUS} CPUs`)

    if (SPEED) { // the same loop once, then once per CPU at the same time
      await run('work() { i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; }; t() { read u r < /proc/uptime; echo $u | tr -d .; }; echo defined-$((1+1))', /defined-2/)
      const together = `for c in $(seq ${CPUS}); do work & done; wait`
      await run(`${together}; ${together}; work; echo warm-$((1+1))`, /warm-2/) // every CPU's JIT compiles the loop for itself
      const one = Number(/one=(\d+)=/.exec(await run('a=$(t); work; b=$(t); echo one=$((b-a))=', /one=\d+=/))[1])
      let all = Infinity // the best of three: the kernel may start two of them on one CPU
      for (let k = 0; k < 3; k++) all = Math.min(all, Number(/all=(\d+)=/.exec(await run(`a=$(t); ${together}; b=$(t); echo all=$((b-a))=`, /all=\d+=/))[1]))
      const gain = one * CPUS / all
      check(gain > 1.3, `${CPUS} loops at once: ${(all / 100).toFixed(2)} s, one ${(one / 100).toFixed(2)} s: ${gain.toFixed(1)}x the work of one CPU`)
    }

    // a writer per CPU: every line whole, and each writer's lines in order
    await run(`for c in $(seq ${CPUS}); do (n=0; while [ $n -lt 300 ]; do n=$((n+1)); echo "<w$c:$n>"; done) & done; wait; echo written-$((1+1))`, /written-2/)
    const lines = out.slice(out.lastIndexOf('\0')).match(/<w\d+:\d+>\r?\n/g) ?? []
    const next = new Map(); let ordered = true
    for (const l of lines) { const [, w, n] = /<w(\d+):(\d+)>/.exec(l); if ((next.get(w) ?? 1) !== Number(n)) ordered = false; next.set(w, Number(n) + 1) }
    check(lines.length === 300 * CPUS && ordered, `${CPUS} writers at once: ${lines.length} whole lines, each writer's in order`)

    // suspend with a process on every CPU, resume as a new page would
    await run(`echo state-$((6*7)) > /tmp/state; X=kept; for c in $(seq ${CPUS}); do (while :; do :; done) & P="$P $!"; done; echo busy-$((1+1))`, /busy-2/)
    kernel.postMessage({ t: 'suspend' })
    await until(() => suspended || /suspend failed/.test(log))
    check(suspended, `suspended with ${CPUS} busy CPUs`)
    con = null
    kernel.postMessage('again')
    boot(150, 40) // in a window of another size
    await until(() => /resume: [\d.]+ MiB copied in/.test(log))
    const back = await run('cat /tmp/state; echo X=$X; a=0; for p in $P; do kill -0 $p && a=$((a+1)); done; echo alive=$a=; echo cpus=$(grep -c ^processor /proc/cpuinfo)=', /cpus=\d+=/)
    check(/state-42/.test(back) && /X=kept/.test(back) && back.includes(`alive=${CPUS}=`) && back.includes(`cpus=${CPUS}=`), 'resumed: the file, the shell variable, the busy processes and the CPUs are there')
    check((await run('echo size=$(stty size | tr " " x)=', /size=\d+x\d+=/)).includes('size=40x150='), 'and the terminal has the new window\'s size')
    await run('kill $P; wait; echo killed-$((1+1))', /killed-2/)
  }

  type('exit\r')
  await until(() => done)
  check(/exit 0 \(power off\)/.test(log) && !/jit: .* [1-9]\d* failed|jit: compile|trap/.test(log), 'powered off; no JIT compile failed')
  console.log(`all ${passed} passed`)
  process.exit(0)
}
