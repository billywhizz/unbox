// Tests for gen-cert.js, and relay.js + serve.js over TLS with what it makes:
//
//   node tests/gen-cert-test.js
//
// Makes certificates in a temporary directory: checks the fields, the key file's mode, that existing files are
// kept without --force and replaced with it, that bad names are refused; then starts relay.js and serve.js with a
// localhost certificate and connects with it as the only trusted CA (a WebSocket upgrade, a page), and with a name
// the certificate doesn't have (refused).
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, readFileSync, statSync, existsSync } from 'node:fs'
import { X509Certificate, createPrivateKey, createPublicKey } from 'node:crypto'
import { createServer } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const dir = fileURLToPath(new URL('..', import.meta.url)) // the repository root
const tmp = mkdtempSync(join(tmpdir(), 'unbox-gen-cert-test-'))
const children = []
let passed = 0
const done = code => { for (const c of children) c.kill('SIGKILL'); rmSync(tmp, { recursive: true, force: true }); process.exit(code) }
const check = (cond, what) => {
  if (!cond) { console.error(`FAIL: ${what}`); done(1) }
  console.log(`ok ${++passed} - ${what}`)
}
setTimeout(() => { console.error('FAIL: timed out'); done(1) }, 30000).unref()
const genCert = (...args) => spawnSync(process.execPath, [`${dir}gen-cert.js`, ...args], { encoding: 'utf8' })
const freePort = () => new Promise(resolve => { const s = createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)) }) })

try {
  // ---- the certificate ----
  const out = join(tmp, 'a')
  let r = genCert('--out', tmp, '--days', '10', 'localhost', '127.0.0.1', 'relay.example.com')
  check(r.status === 0, 'makes cert.pem and key.pem')
  const certPem = readFileSync(join(tmp, 'cert.pem')), keyPem = readFileSync(join(tmp, 'key.pem'))
  const x = new X509Certificate(certPem)
  const key = createPrivateKey(keyPem)
  check(x.subject === 'CN=localhost' && x.subjectAltName === 'DNS:localhost, IP Address:127.0.0.1, DNS:relay.example.com',
    `CN is the first name, every name in the subjectAltName (${x.subjectAltName})`)
  check(x.verify(createPublicKey(key)) && x.checkPrivateKey(key) && x.issuer === x.subject, 'self-signed, matches its key')
  check(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1', 'ECDSA P-256 key')
  const days = (new Date(x.validTo) - new Date(x.validFrom)) / 86400000
  check(Math.abs(days - 10) < 0.01, `valid --days 10 (${days.toFixed(3)} days)`)
  check((statSync(join(tmp, 'key.pem')).mode & 0o777) === 0o600, 'key.pem is mode 0600')
  check(/^-----BEGIN CERTIFICATE-----\n/.test(certPem.toString()) && /\n-----END CERTIFICATE-----\n$/.test(certPem.toString()), 'PEM armour')

  r = genCert('--out', tmp, 'other.example.com')
  check(r.status !== 0 && readFileSync(join(tmp, 'cert.pem')).equals(certPem), 'existing files kept without --force')
  r = genCert('--out', tmp, '--force', 'other.example.com')
  check(r.status === 0 && new X509Certificate(readFileSync(join(tmp, 'cert.pem'))).subject === 'CN=other.example.com', 'replaced with --force')

  r = genCert('--out', out, 'not a name')
  check(r.status !== 0 && !existsSync(join(out, 'cert.pem')), 'a bad name is refused, nothing written')
  r = genCert('--out', out)
  check(r.status !== 0, 'no names: usage, refused')

  // ---- relay.js and serve.js over TLS with a localhost certificate ----
  const tls = join(tmp, 'tls')
  check(genCert('--out', tls, 'localhost', '127.0.0.1').status === 0, 'a localhost certificate')
  const ca = readFileSync(join(tls, 'cert.pem'))
  const start = (args, ready) => new Promise((resolve, reject) => {
    const c = spawn(process.execPath, args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] })
    children.push(c)
    let log = ''
    c.stdout.on('data', d => { log += d; if (ready.test(log)) resolve(c) })
    c.on('exit', code => reject(new Error(`${args[0]} exited (${code}): ${log}`)))
  })
  // one request over TLS; resolves the first response line, or the error code
  const ask = (port, servername, request) => new Promise(resolve => {
    const s = tlsConnect({ host: '127.0.0.1', port, servername, ca }, () => s.write(request))
    s.on('data', d => { resolve(`${s.getProtocol()} ${d.toString().split('\r\n')[0]}`); s.destroy() })
    s.on('error', e => resolve(e.code))
  })

  const relayPort = await freePort()
  await start(['relay.js', '--host', '127.0.0.1', '--port', String(relayPort), '--cert', join(tls, 'cert.pem'), '--key', join(tls, 'key.pem')], /unbox relay on wss:/)
  const upgrade = 'GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n'
  let a = await ask(relayPort, 'localhost', upgrade)
  check(/^TLSv1\.3 HTTP\/1\.1 101 /.test(a), `relay.js: TLS with the certificate trusted, WebSocket upgrade (${a})`)
  a = await ask(relayPort, 'fire.example.com', upgrade)
  check(a === 'ERR_TLS_CERT_ALTNAME_INVALID', `relay.js: a name not in the certificate is refused (${a})`)

  const webPort = await freePort()
  await start(['serve.js', String(webPort), '--cert', join(tls, 'cert.pem'), '--key', join(tls, 'key.pem')], /serving .* on https:/)
  a = await ask(webPort, 'localhost', 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
  check(/^TLSv1\.3 HTTP\/1\.1 200 /.test(a), `serve.js: https with the certificate trusted (${a})`)

  console.log(`all ${passed} passed`)
  done(0)
} catch (e) {
  console.error(`FAIL: ${e.stack}`)
  done(1)
}
