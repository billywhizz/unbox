// Tests for serve.js (the development file server): what it serves and refuses, gzip, ETags, cache headers.
//
//   node tests/serve-test.js
//
// Starts serve.js twice on free ports (default caching, and --max-age 0) and checks: pages and binaries with their
// types; keys, certificates and dot-paths (.git, .licenses) refused; ../ can't leave the repository; gzip when asked
// for, and its own ETag; 304 for a matching If-None-Match; cache-control max-age / no-cache.
import { spawn } from 'node:child_process'
import { createServer } from 'node:net'
import { request } from 'node:http'
import { gunzipSync } from 'node:zlib'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const dir = fileURLToPath(new URL('..', import.meta.url)) // the repository root
const children = []
let passed = 0
const done = code => { for (const c of children) c.kill('SIGKILL'); process.exit(code) }
const check = (cond, what) => {
  if (!cond) { console.error(`FAIL: ${what}`); done(1) }
  console.log(`ok ${++passed} - ${what}`)
}
setTimeout(() => { console.error('FAIL: timed out'); done(1) }, 30000).unref()
const freePort = () => new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })
const start = async (...args) => {
  const port = await freePort()
  await new Promise((resolve, reject) => {
    const c = spawn(process.execPath, ['serve.js', String(port), ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] })
    children.push(c)
    c.stdout.on('data', d => { if (/serving /.test(d)) resolve() })
    c.on('exit', code => reject(new Error(`serve.js exited (${code})`)))
  })
  return port
}
// a raw path (no URL normalisation by the client), optional headers -> { status, headers, body }
const get = (port, path, headers = {}) => new Promise((resolve, reject) => {
  const r = request({ host: '127.0.0.1', port, path, headers }, res => {
    const chunks = []
    res.on('data', c => chunks.push(c))
    res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }))
  })
  r.on('error', reject)
  r.end()
})

try {
  const port = await start()
  let r = await get(port, '/')
  check(r.status === 200 && /text\/html/.test(r.headers['content-type']) && r.body.toString().includes('<title>unbox</title>'), '/ is the landing page')
  r = await get(port, '/machine.html')
  check(r.status === 200 && r.body.toString().includes('machine.js'), '/machine.html')
  r = await get(port, '/kernel.wasm')
  check(r.status === 200 && r.headers['content-type'] === 'application/wasm' && r.body.subarray(0, 4).equals(Buffer.from([0, 0x61, 0x73, 0x6d])),
    'kernel.wasm as application/wasm (compileStreaming needs it)')
  r = await get(port, '/identity.js')
  check(r.status === 200 && /text\/javascript/.test(r.headers['content-type']), 'scripts as text/javascript')

  for (const path of ['/key.pem', '/cert.pem', '/exit-key.pem', '/.git/config', '/.gitignore', '/.licenses/THIRD-PARTY.md', '/scratch/../.git/HEAD'])
    check((await get(port, path)).status === 403, `refused: ${path}`)
  r = await get(port, '/../../../../etc/passwd')
  check(r.status === 404 || r.status === 403, `../ stays inside the repository (${r.status})`)
  check((await get(port, '/no-such-file.js')).status === 404, 'a missing file is 404')

  const plain = readFileSync(`${dir}machine.js`)
  r = await get(port, '/machine.js', { 'accept-encoding': 'gzip' })
  check(r.headers['content-encoding'] === 'gzip' && gunzipSync(r.body).equals(plain) && r.headers.vary === 'Accept-Encoding', 'gzip when asked for, same bytes')
  const gzTag = r.headers.etag
  r = await get(port, '/machine.js')
  check(!r.headers['content-encoding'] && r.body.equals(plain) && r.headers.etag !== gzTag, 'plain otherwise, with its own ETag')
  r = await get(port, '/machine.js', { 'if-none-match': r.headers.etag })
  check(r.status === 304 && r.body.length === 0, '304 for a matching If-None-Match')
  check((await get(port, '/machine.js')).headers['cache-control'] === 'max-age=86400', 'cache-control max-age=86400 by default')

  const port0 = await start('--max-age', '0')
  check((await get(port0, '/machine.js')).headers['cache-control'] === 'no-cache', '--max-age 0: cache-control no-cache')

  console.log(`all ${passed} passed`)
  done(0)
} catch (e) {
  console.error(`FAIL: ${e.stack}`)
  done(1)
}
