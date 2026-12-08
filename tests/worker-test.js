// The kernel in a thread of its own, as in the browser (kernel.js in a worker): the page's thread stays free while the
// guest is busy, network frames cross both ways, a flood of console output is held back while the terminal is behind, and ^C gets through to it.
// Node 26 (JSPI); the worker thread gets an in-memory IndexedDB and a fetch for this directory's files.
//
//   node tests/worker-test.js
import { Worker, isMainThread, parentPort } from 'node:worker_threads'
import { readFileSync } from 'node:fs'
import { extname } from 'node:path'
import { fileURLToPath } from 'node:url'

if (typeof WebAssembly.Suspending !== 'function') { console.log(`skipped: needs JSPI (Node 26), this is ${process.version}`); process.exit(0) }

if (!isMainThread) {
  const dir = fileURLToPath(new URL('..', import.meta.url))
  const { fakeIndexedDB } = await import('./fake-idb.js')
  globalThis.indexedDB = fakeIndexedDB()
  globalThis.fetch = async url => new Response(readFileSync(`${dir}${url}`), { headers: { 'content-type': extname(url) === '.wasm' ? 'application/wasm' : 'application/octet-stream' } })
  const { runKernel } = await import('../kernel.js')
  // a worker's global scope: postMessage(message, transfer) and onmessage
  const scope = { onmessage: null, postMessage: (m, transfer) => parentPort.postMessage(m, transfer) }
  parentPort.on('message', data => scope.onmessage({ data }))
  runKernel(scope)
} else {
  let out = '', log = '', passed = 0, done = false
  const check = (cond, what) => {
    if (!cond) { console.error(`FAIL: ${what}\n--- log ---\n${log}\n--- console (tail) ---\n${out.slice(-1500)}`); process.exit(1) }
    console.log(`ok ${++passed} - ${what}`)
  }
  setTimeout(() => check(false, 'timed out'), 90000).unref()
  const until = cond => new Promise(resolve => { const t = setInterval(() => { if (cond()) { clearInterval(t); resolve() } }, 5) })
  const dec = new TextDecoder()
  const kernel = new Worker(new URL(import.meta.url))
  // the terminal: draws at once, or (slow) nothing until told to
  let slow = false, held = 0, received = 0
  kernel.on('error', e => check(false, `worker error: ${e.stack}`))
  kernel.on('message', m => {
    if (m.t === 'log') log += `${m.text}\n`
    if (m.t === 'done') done = true
    if (m.t === 'frame') { const r = answer(m.f); if (r) kernel.postMessage({ t: 'frame', f: r }, [r.buffer]) }
    if (m.t !== 'out') return
    received += m.bytes.length
    out = (out + dec.decode(m.bytes, { stream: true })).slice(-100000)
    if (slow) held += m.bytes.length
    else kernel.postMessage({ t: 'shown', n: m.bytes.length })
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
  kernel.postMessage({ t: 'boot', n: 0, name: 'test', mem: 64, disk: null, cmdline: null, append: null, jit: true })
  kernel.postMessage({ t: 'size', cols: 80, rows: 24 })
  kernel.postMessage({ t: 'net', net: { ip: '10.1.2.3', gw: '10.0.0.1' } })
  await until(() => /# $/.test(out))
  check(true, 'booted to a shell in a worker thread')

  type('ping -c 3 10.9.8.7\r')
  await until(() => /packet loss/.test(out))
  check(/ 3 packets received, 0% packet loss/.test(out), 'the guest pings through the page (frames both ways)')

  // the longest this thread went without running a 5 ms timer while the guest computes
  let last = performance.now(), gap = 0
  const ticks = setInterval(() => { const now = performance.now(); gap = Math.max(gap, now - last); last = now }, 5)
  type('i=0; s=0; while [ $i -lt 20000 ]; do i=$((i+1)); s=$((s+i*3)); done; echo sum=$s\r')
  await until(() => /sum=600030000/.test(out))
  clearInterval(ticks)
  check(gap < 100, `the page's thread stayed free while the guest was busy (longest gap ${gap.toFixed(0)} ms)`)

  slow = true
  const before = received
  type('yes 0123456789012345678901234567890123456789\r')
  await new Promise(r => setTimeout(r, 3000))
  const flood = received - before
  check(flood > 200000 && flood < 4 << 20, `a terminal that draws nothing gets ${(flood / 1024).toFixed(0)} KiB of a flood, then the guest waits`)
  const at = received
  await new Promise(r => setTimeout(r, 500))
  check(received === at, 'and nothing more while it is behind')
  slow = false
  type('\x03')
  kernel.postMessage({ t: 'shown', n: held })
  await until(() => /\^C[^]*# $/.test(out))
  type('echo after-$((40+2))\r')
  await until(() => /\nafter-42/.test(out))
  check(true, '^C stopped the flood and the shell works')

  type('exit\r')
  await until(() => done)
  check(/exit 0 \(power off\)/.test(log) && / 0 failed/.test(log), 'powered off; no JIT compile failed')
  console.log(`all ${passed} passed`)
  process.exit(0)
}
