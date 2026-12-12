// identity.js: this browser's unbox identity, its machines, the allow-list and settings (IndexedDB "unbox"), and the
// addresses derived from identities.
//
// Identity: an Ed25519 key pair (WebCrypto). Made extractable for one moment so a backup can be taken, then imported
// back non-extractable, and only that copy is stored (store "identity", key "self"): script on the page can sign with
// it but can't read it out. The id is the raw public key, base64url (43 characters). A backup is a JSON file with
// the private key (PKCS#8) encrypted under a passphrase (PBKDF2-SHA-256 -> AES-GCM). Lose both and the identity is
// gone: peers' allow-lists won't know a new one; the machines and their disks stay (they're keyed by number).
// Needs a secure context (https or localhost) and Ed25519 in WebCrypto.
//
// Addresses: machine n (0..15) of identity id is "<id>.<n>"; its IPv4 address is derived, so any page can check it:
// 10.0.0.0/8, a /28 per identity (20 bits of SHA-256(raw public key), never 0, never the last /28), machine n at
// offset n. 10.0.0.1 (prefix 0) is the made-up gateway every guest routes through.
//
// Stores: "identity" (key "self"), "machines" ({ n, name, mem, cpus, disk: a disk id or null, created, knocked: the
// addresses a suspended machine had knocked on, knocked again when it resumes }), "disks" ({ id, name,
// size (bytes), db (its database: chunks + meta, disks.js), created }), "peers" ({ id, name, machines: [n] they may
// connect to, blocked, since }), "settings" (key -> value: "relay", "exit", "relayExit", "exitMesh").

export const GATEWAY = '10.0.0.1'
export const MACHINES = 16
// The relay a page uses unless the landing page or ?relay= says otherwise. Running your own: change this line.
export const DEFAULT_RELAY = 'wss://unkernel.billywhizz.io:4000/'

const enc = new TextEncoder()
export const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
export const unb64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
export const isId = s => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s)
export function parseAddr (addr) {
  const m = /^([A-Za-z0-9_-]{43})\.(\d{1,2})$/.exec(addr ?? '')
  return m && Number(m[2]) < MACHINES ? { id: m[1], n: Number(m[2]) } : null
}
export const short = a => a.includes('.') ? `${a.slice(0, 8)}..${a.slice(a.lastIndexOf('.'))}` : `${a.slice(0, 8)}..`

// ---- IndexedDB ----
const req = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
let dbp = null
function db () {
  if (!dbp) {
    // version 2 added machines and settings, 3 disks (version 1 had identity and peers): create whatever is missing
    const open = indexedDB.open('unbox', 3)
    open.onupgradeneeded = () => {
      const d = open.result, have = d.objectStoreNames
      if (!have.contains('identity')) d.createObjectStore('identity')
      if (!have.contains('machines')) d.createObjectStore('machines', { keyPath: 'n' })
      if (!have.contains('peers')) d.createObjectStore('peers', { keyPath: 'id' })
      if (!have.contains('settings')) d.createObjectStore('settings')
      if (!have.contains('disks')) d.createObjectStore('disks', { keyPath: 'id' })
    }
    dbp = req(open)
  }
  return dbp
}
async function store (name, mode = 'readonly') { return (await db()).transaction(name, mode).objectStore(name) }
const all = async name => req((await store(name)).getAll())

// ---- identity ----
function needCrypto () {
  if (!globalThis.isSecureContext || !crypto.subtle) throw new Error('unbox needs a secure context (https or localhost) for WebCrypto')
}
const wrap = ({ id, privateKey, created }) =>
  ({ id, created, sign: async bytes => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, bytes)) })

// This browser's identity, or null if it has none yet.
export async function identity () {
  needCrypto()
  const rec = await req((await store('identity')).get('self'))
  return rec ? wrap(rec) : null
}

async function keep (id, pkcs8, created) {
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign'])
  const rec = { id, privateKey, created }
  await req((await store('identity', 'readwrite')).put(rec, 'self'))
  return wrap(rec)
}

// Makes a new identity (replacing any). With a passphrase it also returns a backup (a JSON string to save).
export async function createIdentity (passphrase = null) {
  needCrypto()
  let pair
  try { pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) } catch (e) {
    throw new Error(`this browser has no Ed25519 in WebCrypto (${e.message})`)
  }
  const id = b64url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)))
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))
  const created = new Date().toISOString()
  const backup = passphrase ? await seal(id, created, pkcs8, passphrase) : null
  const me = await keep(id, pkcs8, created)
  pkcs8.fill(0)
  return { me, backup }
}

const KDF_ITERATIONS = 600000
async function aesKey (passphrase, salt) {
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey'])
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: KDF_ITERATIONS }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'])
}
async function seal (id, created, pkcs8, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12))
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(id) }, await aesKey(passphrase, salt), pkcs8))
  return JSON.stringify({ format: 'unbox-identity-1', id, created, kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: KDF_ITERATIONS, salt: b64url(salt) },
    cipher: { name: 'AES-GCM', iv: b64url(iv) }, key: b64url(data) }, null, 2)
}

// Restores an identity from a backup (replacing any). Throws on a wrong passphrase or a damaged file.
export async function restoreIdentity (text, passphrase) {
  needCrypto()
  let b
  try { b = JSON.parse(text) } catch { throw new Error('not an unbox identity backup (not JSON)') }
  if (b?.format !== 'unbox-identity-1' || !isId(b.id)) throw new Error('not an unbox identity backup')
  let pkcs8
  try {
    pkcs8 = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64url(b.cipher.iv), additionalData: enc.encode(b.id) },
      await aesKey(passphrase, unb64url(b.kdf.salt)), unb64url(b.key)))
  } catch { throw new Error('wrong passphrase, or the backup is damaged') }
  // the key must be the one the backup names
  const probe = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign'])
  const jwk = await crypto.subtle.exportKey('jwk', probe)
  if (jwk.x !== b.id) throw new Error('the backup\'s key does not match its id')
  const me = await keep(b.id, pkcs8, b.created)
  pkcs8.fill(0)
  return me
}

// Checks an Ed25519 signature by identity id over the UTF-8 text.
export async function verify (id, text, sig) {
  try {
    const key = await crypto.subtle.importKey('raw', unb64url(id), { name: 'Ed25519' }, false, ['verify'])
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, unb64url(sig), enc.encode(text))
  } catch { return false }
}
export const signText = async (me, text) => b64url(await me.sign(enc.encode(text)))

// The IPv4 address of machine n of identity id (dotted string).
export async function addressOf (id, n) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', unb64url(id)))
  const bits = ((h[0] << 12) | (h[1] << 4) | (h[2] >> 4)) >>> 0 // 20 bits
  const prefix = 1 + (bits % ((1 << 20) - 2)) // 1 .. 2^20-2: not the gateway's /28, not the one holding 10.255.255.255
  const a = ((10 << 24) | (prefix << 4) | n) >>> 0
  return [a >>> 24, (a >>> 16) & 255, (a >>> 8) & 255, a & 255].join('.')
}

// ---- machines ----
// Machines made before disks were their own (until 2026-12-02) have disk = a size ("512M") and the disk in database
// unbox-disk-<n>: they get a disk record for that database, once.
let migrated = null
const migrate = () => migrated ??= (async () => {
  for (const m of await all('machines')) {
    if (typeof m.disk !== 'string' || !/^\d+[KMG]?$/i.test(m.disk)) continue
    const d = { id: newId(), name: `${m.name} disk`, size: parseSize(m.disk), db: `unbox-disk-${m.n}`, created: m.created }
    await req((await store('disks', 'readwrite')).put(d))
    m.disk = d.id
    await req((await store('machines', 'readwrite')).put(m))
  }
})()
export const machines = async () => { await migrate(); return (await all('machines')).sort((a, b) => a.n - b.n) }
export async function machine (n) { await migrate(); return (await req((await store('machines')).get(n))) ?? null }
// Adds a machine at the lowest free number: { name, mem (MiB), cpus, disk: null, a size ("512M": a new disk) or a free
// disk's id }.
export async function addMachine ({ name, mem = 64, cpus = 1, disk = null }) {
  const used = new Set((await machines()).map(m => m.n))
  let n = 0
  while (used.has(n)) n++
  if (n >= MACHINES) throw new Error(`at most ${MACHINES} machines`)
  name = name || `machine ${n}`
  let diskId = null
  if (disk && /^\d+[KMG]?$/i.test(disk)) diskId = (await addDisk({ name: `${name} disk`, size: disk })).id
  else if (disk) { await freeDisk(disk); diskId = disk }
  const m = { n, name, mem, cpus, disk: diskId, created: new Date().toISOString() }
  await req((await store('machines', 'readwrite')).add(m))
  return m
}
// Removes a machine and its suspended state; its disk stays (in the disks list).
export async function removeMachine (n) {
  await req((await store('machines', 'readwrite')).delete(n))
  await req(indexedDB.deleteDatabase(snapshotDb(n)))
}
// The number of CPUs of a stopped machine (machines made before this setting have none: 1).
export async function setCpus (n, cpus) {
  const m = await machine(n)
  if (!m) throw new Error(`no machine ${n}`)
  if ((await suspendedMachines()).has(n)) throw new Error(`${m.name} is suspended: resume it and stop it before changing its CPUs`)
  m.cpus = cpus
  await req((await store('machines', 'readwrite')).put(m))
}
// The addresses a machine knocked on when it was suspended (machine.js knocks on them again when it starts; null clears).
export async function setKnocked (n, list) {
  const m = await machine(n)
  if (!m) return
  if (list?.length) m.knocked = list; else delete m.knocked
  await req((await store('machines', 'readwrite')).put(m))
}
// Attaches a disk (an id, or null for none) to a stopped machine. A suspended machine keeps its disk: its snapshot
// is of that disk.
export async function attachDisk (n, id) {
  const m = await machine(n)
  if (!m) throw new Error(`no machine ${n}`)
  if ((await suspendedMachines()).has(n)) throw new Error(`${m.name} is suspended: resume it and stop it before changing its disk`)
  if (id) await freeDisk(id)
  m.disk = id || null
  await req((await store('machines', 'readwrite')).put(m))
}

// ---- disks (records; their contents: disks.js) ----
const newId = () => [...crypto.getRandomValues(new Uint8Array(4))].map(b => b.toString(16).padStart(2, '0')).join('')
export const parseSize = s => {
  if (typeof s === 'number') return s
  const m = /^(\d+)([KMG]?)$/i.exec(s ?? '')
  return m ? Number(m[1]) * { '': 1, K: 1024, M: 1 << 20, G: 1 << 30 }[m[2].toUpperCase()] : NaN
}
export const DISK_CHUNK = 65536
export const disks = async () => { await migrate(); return (await all('disks')).sort((a, b) => a.created < b.created ? -1 : 1) }
export async function disk (id) { await migrate(); return (await req((await store('disks')).get(id))) ?? null }
// A new, empty disk: { name, size: bytes or "512M" } (at least 1M, a multiple of 64K).
export async function addDisk ({ name, size, db = null }) {
  const bytes = parseSize(size)
  if (!(bytes >= 1 << 20) || bytes % DISK_CHUNK) throw new Error(`disk size ${size}: at least 1M, a multiple of 64K`)
  const id = newId()
  const d = { id, name: name || `disk ${id}`, size: bytes, db: db ?? `unbox-disk-${id}`, created: new Date().toISOString() }
  await req((await store('disks', 'readwrite')).add(d))
  return d
}
export async function renameDisk (id, name) {
  const d = await disk(id)
  if (!d) throw new Error(`no disk ${id}`)
  d.name = name
  await req((await store('disks', 'readwrite')).put(d))
}
// (disks.js importDisk: the size is known only at the end of the image)
export async function setDiskSize (id, size) {
  const d = await disk(id)
  d.size = size
  await req((await store('disks', 'readwrite')).put(d))
}
// The machine a disk is attached to, or null.
export async function diskOwner (id) { return (await machines()).find(m => m.disk === id) ?? null }
async function freeDisk (id) {
  if (!await disk(id)) throw new Error(`no disk ${id}`)
  const owner = await diskOwner(id)
  if (owner) throw new Error(`that disk is attached to ${owner.name}`)
}
// Deletes a disk that no machine has.
export async function removeDisk (id) {
  await freeDisk(id)
  const d = await disk(id)
  await req((await store('disks', 'readwrite')).delete(id))
  await req(indexedDB.deleteDatabase(d.db))
}
// A suspended machine's state (machine.js "suspend / resume"): its own database, so it goes with one delete.
export const snapshotDb = n => `unbox-snapshot-${n}`
// The numbers of the machines that are suspended (they have a snapshot database).
export async function suspendedMachines () {
  const names = (await indexedDB.databases?.()) ?? []
  return new Set(names.map(d => /^unbox-snapshot-(\d+)$/.exec(d.name)?.[1]).filter(Boolean).map(Number))
}

// ---- allow-list ----
export const peers = () => all('peers')
export async function peer (id) { return (await req((await store('peers')).get(id))) ?? null }
export async function allows (id, n) { const p = await peer(id); return !!p && !p.blocked && p.machines.includes(n) }
export async function isBlocked (id) { return !!(await peer(id))?.blocked }
async function update (id, fn) {
  const p = (await peer(id)) ?? { id, name: '', machines: [], blocked: false, since: new Date().toISOString() }
  fn(p)
  await req((await store('peers', 'readwrite')).put(p))
}
export const allow = (id, n) => update(id, p => { if (!p.machines.includes(n)) p.machines.push(n); p.machines.sort((a, b) => a - b); p.blocked = false })
export const disallow = (id, n) => update(id, p => { p.machines = p.machines.filter(m => m !== n) })
export const block = id => update(id, p => { p.blocked = true; p.machines = [] })
export const renamePeer = (id, name) => update(id, p => { p.name = name })
export async function forget (id) { await req((await store('peers', 'readwrite')).delete(id)) }

// ---- settings ----
export async function setting (key) { return (await req((await store('settings')).get(key))) ?? null }
export async function setSetting (key, value) { await req((await store('settings', 'readwrite')).put(value, key)) }
// The relay: ?relay= on the page, else the landing page's setting, else DEFAULT_RELAY.
export async function relayUrl (params) {
  const r = params?.get('relay') || await setting('relay') || DEFAULT_RELAY
  return normalizeRelay(r) ?? `${r.replace(/\/+$/, '')}/`
}
// The link that asks to connect to a machine. It names the relay unless that is the default: both sides must use the same.
export function shareLink (addr, relay) {
  const u = new URL('./', location.href)
  u.searchParams.set('peer', addr)
  if (relay !== DEFAULT_RELAY) u.searchParams.set('relay', relay)
  return u
}
// This computer, a private IPv4 address or a .local name: where an https page may use plain ws:// (Chrome, after asking;
// it doesn't for other names, even if they resolve to a private address).
export const isLocalHost = host => host === 'localhost' || /\.local$/i.test(host) ||
  /^(127|10)(\.\d{1,3}){3}$|^192\.168(\.\d{1,3}){2}$|^172\.(1[6-9]|2\d|3[01])(\.\d{1,3}){2}$/.test(host)
// What people paste for a relay: the https:// address they opened in the browser, a bare host:port (ws:// if it is local,
// else wss://), or ws(s)://.
// Returns the wss:// (ws:// for http://) URL with a trailing slash, or null if it isn't one.
export function normalizeRelay (s) {
  s = (s ?? '').trim()
  if (!s) return null
  if (!/^[a-z]+:\/\//i.test(s)) s = `${isLocalHost(s.replace(/[:/].*$/, '')) ? 'ws' : 'wss'}://${s}`
  let u
  try { u = new URL(s) } catch { return null }
  const scheme = { 'https:': 'wss:', 'wss:': 'wss:', 'http:': 'ws:', 'ws:': 'ws:' }[u.protocol]
  if (!scheme || !u.host) return null
  return `${scheme}//${u.host}/`
}
