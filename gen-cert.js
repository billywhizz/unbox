// gen-cert.js: a self-signed TLS certificate and key for relay.js and serve.js. Zero dependencies: plain `node`.
//
//   node gen-cert.js [--days 365] [--out DIR (made if missing)] [--force] NAME [NAME...]
//   node gen-cert.js relay.example.com            -> cert.pem, key.pem in the current directory
//   node gen-cert.js localhost 127.0.0.1          (a NAME that is an IPv4 address goes in as an IP address)
//
// Node can make keys but not certificates, so the certificate is encoded here (DER, then PEM): X.509 v3, an ECDSA P-256
// key, signed with SHA-256 by itself, CN = the first NAME, and a subjectAltName with every NAME (browsers match the
// hostname against the subjectAltName only, never the CN). The key is PKCS#8 PEM, written with mode 0600.
// Existing files are kept unless --force.
//
// A browser accepts it once you trust it: import cert.pem as a certificate authority (Chrome: Settings > Privacy and
// security > Security > Manage certificates > Authorities > Import). Only your browser: for a public relay use a
// certificate from a real CA (e.g. Let's Encrypt).
import { generateKeyPairSync, sign, randomBytes, X509Certificate } from 'node:crypto'
import { existsSync, writeFileSync, chmodSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { isIPv4 } from 'node:net'

const usage = 'usage: node gen-cert.js [--days N] [--out DIR] [--force] NAME [NAME...]'
const names = []
let days = 365, out = '.', force = false
const argv = process.argv.slice(2)
for (let i = 0; i < argv.length; i++) {
  const a = argv[i]
  if (a === '--days') days = Number(argv[++i])
  else if (a === '--out') out = argv[++i]
  else if (a === '--force') force = true
  else if (a.startsWith('-')) { console.error(usage); process.exit(1) }
  else names.push(a)
}
if (!names.length || !(Number.isInteger(days) && days > 0) || !out) { console.error(usage); process.exit(1) }
for (const n of names) {
  if (!isIPv4(n) && !/^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(n)) {
    console.error(`not a DNS name or IPv4 address: ${n}`); process.exit(1)
  }
}
const certPath = join(out, 'cert.pem'), keyPath = join(out, 'key.pem')
if (!force && (existsSync(certPath) || existsSync(keyPath))) {
  console.error(`${existsSync(certPath) ? certPath : keyPath} exists: keeping it (--force to replace)`); process.exit(1)
}

// ---- DER ----
function len (n) {
  if (n < 128) return Buffer.from([n])
  const b = []
  for (; n > 0; n >>= 8) b.unshift(n & 255)
  return Buffer.from([0x80 | b.length, ...b])
}
const tlv = (tag, ...parts) => { const body = Buffer.concat(parts); return Buffer.concat([Buffer.from([tag]), len(body.length), body]) }
const seq = (...p) => tlv(0x30, ...p)
const set = (...p) => tlv(0x31, ...p)
function int (bytes) { // a non-negative INTEGER from big-endian bytes
  let b = Buffer.from(bytes)
  while (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.subarray(1)
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b])
  return tlv(0x02, b)
}
function oid (s) {
  const [a, b, ...rest] = s.split('.').map(Number)
  const out = [40 * a + b]
  for (let v of rest) {
    const enc = [v & 0x7f]
    for (v = Math.floor(v / 128); v > 0; v = Math.floor(v / 128)) enc.unshift(0x80 | (v & 0x7f))
    out.push(...enc)
  }
  return tlv(0x06, Buffer.from(out))
}
function time (d) { // UTCTime up to 2049, GeneralizedTime from 2050 (RFC 5280 4.1.2.5)
  const s = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z' // YYYYMMDDHHMMSSZ
  return d.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(s.slice(2))) : tlv(0x18, Buffer.from(s))
}
const name = cn => seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn))))) // CN, UTF8String

// ---- the certificate ----
const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const ecdsaSha256 = seq(oid('1.2.840.10045.4.3.2'))
const serial = randomBytes(16); serial[0] &= 0x7f // positive, 128 bits at most
const from = new Date(Date.now() - 60 * 1000) // a minute back: clocks differ
const until = new Date(from.getTime() + days * 86400 * 1000)
const san = seq(...names.map(n => isIPv4(n) ? tlv(0x87, Buffer.from(n.split('.').map(Number))) : tlv(0x82, Buffer.from(n))))
const tbs = seq(
  tlv(0xa0, int([2])), // version: v3
  int(serial),
  ecdsaSha256,
  name(names[0]), // issuer = subject: self-signed
  seq(time(from), time(until)),
  name(names[0]),
  publicKey.export({ type: 'spki', format: 'der' }),
  tlv(0xa3, seq(seq(oid('2.5.29.17'), tlv(0x04, san)))) // extensions: subjectAltName
)
const signature = sign('sha256', tbs, privateKey) // ECDSA, DER-encoded (r, s): what X.509 wants
const der = seq(tbs, ecdsaSha256, tlv(0x03, Buffer.from([0]), signature))
const pem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`

// check it parses and verifies before writing anything
const x = new X509Certificate(pem)
if (!x.verify(publicKey) || !x.checkPrivateKey(privateKey)) { console.error('gen-cert.js: the certificate does not verify (a bug)'); process.exit(1) }

mkdirSync(out, { recursive: true })
writeFileSync(keyPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
chmodSync(keyPath, 0o600)
writeFileSync(certPath, pem)
console.log(`${certPath}: ${x.subject}, ${x.subjectAltName}, valid until ${x.validTo}`)
console.log(`${keyPath}: ECDSA P-256 (keep it private)`)
console.log(`fingerprint (SHA-256): ${x.fingerprint256}`)
