// Cross-origin isolation: what the service worker (sw.js) does to which responses, when a page installs it and reloads
// (isolate.js), and serve.js sending the headers itself. No browser: the worker's and the page's globals are stand-ins.
//
//   node tests/isolate-test.js
import { readFileSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { isolate } from '../isolate.js'

let passed = 0
const check = (cond, what) => { if (!cond) { console.error(`FAIL: ${what}`); process.exit(1) } console.log(`ok ${++passed} - ${what}`) }
const isolated = h => h.get('cross-origin-opener-policy') === 'same-origin' && h.get('cross-origin-embedder-policy') === 'require-corp'

// ---- sw.js ----
const on = {}
let served = () => new Response('body', { status: 200, headers: { 'content-type': 'text/html', etag: '"x"' } })
new Function('addEventListener', 'skipWaiting', 'clients', 'location', 'fetch', readFileSync(new URL('../sw.js', import.meta.url), 'utf8'))(
  (type, f) => { on[type] = f }, () => {}, { claim: async () => {} }, { origin: 'https://x.test' }, async () => served())
// null: left to the browser
const respond = request => { let r = null; on.fetch({ request, respondWith: p => { r = p } }); return r }
let r = await respond({ url: 'https://x.test/unbox/', mode: 'navigate', destination: 'document' })
check(isolated(r.headers) && r.status === 200 && r.headers.get('etag') === '"x"' && await r.text() === 'body', 'a page gets the two headers, and is otherwise as it was')
r = await respond({ url: 'https://x.test/unbox/cpu-worker.js', mode: 'same-origin', destination: 'worker' })
check(isolated(r.headers), 'so does a worker\'s script')
check(respond({ url: 'https://x.test/unbox/kernel-smp.wasm', mode: 'cors', destination: '' }) === null, 'the kernel is left alone (Chrome keeps its compiled code)')
check(respond({ url: 'https://other.test/', mode: 'navigate', destination: 'document' }) === null, 'other origins are left alone')
const redirect = { type: 'opaqueredirect', status: 0 }
served = () => redirect
check(await respond({ url: 'https://x.test/unbox', mode: 'navigate', destination: 'document' }) === redirect, 'a redirect goes through as it is')

// ---- isolate.js ----
const session = new Map()
let reloads = 0, registered = 0
const page = (o = {}) => {
  globalThis.crossOriginIsolated = false
  globalThis.isSecureContext = true
  globalThis.sessionStorage = { getItem: k => session.get(k) ?? null, setItem: (k, v) => session.set(k, v), removeItem: k => session.delete(k) }
  globalThis.location = { reload: () => { reloads++ } }
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { serviceWorker: { register: async () => { registered++ }, ready: Promise.resolve() } } })
  Object.assign(globalThis, o)
}
const soon = p => Promise.race([p, new Promise(resolve => setTimeout(resolve, 20, 'reloading'))])
page()
check(await soon(isolate()) === 'reloading' && reloads === 1 && registered === 1, 'a first visit installs the service worker and reloads')
page({ crossOriginIsolated: true })
check(await soon(isolate()) === true && reloads === 1 && session.size === 0, 'then the page is isolated and goes on')
page()
check(await soon(isolate()) === 'reloading' && reloads === 2, 'a hard reload (not isolated again) reloads once')
page()
check(await soon(isolate()) === false && reloads === 2, 'if that didn\'t help the page goes on without: no reload loop')
page({ isSecureContext: false })
session.clear()
check(await soon(isolate()) === false && reloads === 2, 'plain http: goes on without')

// ---- serve.js ----
for (const args of [[], ['--no-isolate']]) {
  const port = 20000 + Math.floor(Math.random() * 20000)
  const server = spawn(process.execPath, [fileURLToPath(new URL('../serve.js', import.meta.url)), String(port), ...args], { stdio: ['ignore', 'pipe', 'inherit'] })
  await new Promise(resolve => server.stdout.once('data', resolve))
  const { headers } = await fetch(`http://127.0.0.1:${port}/machine.html`)
  server.kill()
  check(isolated(headers) === !args.length, args.length ? 'serve.js --no-isolate sends no headers (as GitHub Pages)' : 'serve.js sends the headers itself')
}
console.log(`all ${passed} passed`)
process.exit(0)
