// Static server for the unkernel browser sanity check (this directory).
//   node serve.mjs [port, default 8095] [--max-age S, default 86400; 0: no-cache]   then open http://172.16.0.2:<port>/
// Follows the kernel.wasm / initrd.cpio symlinks into repos/joos/build/unkernel.
//
// Caching (the user, 2026-11-28: cache everything, a hard reload gets the latest): every file is `max-age` of a
// day (--max-age S; 0 gives `no-cache`: revalidate each load, 304 while unchanged). Every response has an ETag
// (size + mtime; a gzip body has its own, "...-gz"), so a hard reload or an expired entry revalidates cheaply.
// Chrome's wasm code cache is keyed on the HTTP cache entry, so either way a cached kernel.wasm keeps it.
//
// Compression: gzip when the request accepts it, for text, wasm and cpio over 1 KiB. Compressed bodies are
// kept in memory per file until its ETag changes (kernel.wasm takes ~0.3 s to compress, once per build).
import { createServer } from 'node:http'
import { readFile, stat } from 'node:fs/promises'
import { extname, join, normalize } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { gzip as gzipCb } from 'node:zlib'

const gzip = promisify(gzipCb)
const root = fileURLToPath(new URL('.', import.meta.url))
const xtermRoot = fileURLToPath(new URL('../../../../web/node_modules/@xterm/', import.meta.url))
const args = process.argv.slice(2)
const ageAt = args.indexOf('--max-age')
const maxAge = ageAt >= 0 ? Number(args.splice(ageAt, 2)[1]) : 86400
if (!(maxAge >= 0)) { console.error('usage: node serve.mjs [port] [--max-age seconds]'); process.exit(1) }
const port = Number(args[0] ?? 8095)
const cacheControl = maxAge === 0 ? 'no-cache' : `max-age=${maxAge}`
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm', '.cpio': 'application/octet-stream' }
const compressible = new Set(['.html', '.js', '.mjs', '.css', '.wasm', '.cpio', '.map', '.json'])
const gzCache = new Map()

const acceptsGzip = req => /(^|,)\s*gzip\s*(;\s*q=(?!0(\.0*)?\s*(,|$))[\d.]+)?\s*(,|$)/i.test(req.headers['accept-encoding'] ?? '')

async function gzipped (file, etag) {
  const hit = gzCache.get(file)
  if (hit?.etag === etag) return hit.body
  const body = await gzip(await readFile(file), { level: 6 })
  gzCache.set(file, { etag, body })
  return body
}

createServer(async (req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^(\.\.[/\\])+/, '')
  const base = root
  const file = base === xtermRoot ? join(xtermRoot, path.slice('/xterm/'.length))
    : join(root, path.endsWith('/') ? `${path}index.html` : path)
  if (!file.startsWith(base)) { res.writeHead(403).end(); return }
  try {
    const st = await stat(file)
    const ext = extname(file)
    const gz = compressible.has(ext) && st.size > 1024 && acceptsGzip(req)
    const tag = `${st.size.toString(16)}-${Math.floor(st.mtimeMs).toString(16)}`
    const etag = gz ? `"${tag}-gz"` : `"${tag}"`
    const headers = { 'content-type': types[ext] ?? 'application/octet-stream',
      'cache-control': cacheControl, etag, 'last-modified': st.mtime.toUTCString() }
    if (compressible.has(ext)) headers.vary = 'Accept-Encoding'
    if (req.headers['if-none-match']?.split(/\s*,\s*/).includes(etag)) {
      res.writeHead(304, headers).end()
      console.log(`304 ${req.url}`)
      return
    }
    const body = gz ? await gzipped(file, etag) : await readFile(file)
    if (gz) headers['content-encoding'] = 'gzip'
    headers['content-length'] = body.length
    res.writeHead(200, headers)
    res.end(req.method === 'HEAD' ? undefined : body)
    console.log(`200 ${req.url} ${body.length}${gz ? ` gzip (${st.size})` : ''}`)
  } catch {
    res.writeHead(404).end('not found')
    console.log(`404 ${req.url}`)
  }
}).listen(port, '0.0.0.0', () => console.log(`serving ${root} on http://0.0.0.0:${port}/ (cache-control: ${cacheControl})`))
