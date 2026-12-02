// Tests for disks as their own objects (identity.js records, disks.js contents), with an in-memory IndexedDB:
//
//   node tests/disks-test.js
//
// An old-style machine (disk = a size, data in unbox-disk-<n>) becomes a machine with a disk record for that data;
// attaching/detaching rules (one machine per disk, not while suspended, deleting a machine keeps its disk); clone;
// export as a raw image (gzips small when sparse) and import (also rounding up to 64 KiB, refusing < 1 MiB).
import { fakeIndexedDB } from './fake-idb.js'

globalThis.isSecureContext = true
globalThis.indexedDB = fakeIndexedDB()
let passed = 0
const check = (cond, what) => {
  if (!cond) { console.error(`FAIL: ${what}`); process.exit(1) }
  console.log(`ok ${++passed} - ${what}`)
}
const rejects = async (p, re) => { try { await p; return false } catch (e) { return re.test(e.message) } }
const req = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
const txDone = t => new Promise(resolve => { t.oncomplete = resolve })
const CHUNK = 65536
const pattern = (i, len = CHUNK) => { const b = new Uint8Array(len); for (let j = 0; j < len; j += 4096) b[j] = (i * 7 + j / 4096) & 255 || 1; return b }

// ---- an old-style machine: database "unbox" version 2, a machine with disk "16M", its data in unbox-disk-0 ----
{
  const open = indexedDB.open('unbox', 2)
  open.onupgradeneeded = () => {
    const d = open.result
    d.createObjectStore('identity'); d.createObjectStore('machines', { keyPath: 'n' }); d.createObjectStore('peers', { keyPath: 'id' }); d.createObjectStore('settings')
  }
  const db = await req(open)
  const t = db.transaction('machines', 'readwrite')
  t.objectStore('machines').put({ n: 0, name: 'old', mem: 64, disk: '16M', created: '2026-12-01T00:00:00.000Z' })
  await txDone(t)
  const dopen = indexedDB.open('unbox-disk-0', 1)
  dopen.onupgradeneeded = () => { dopen.result.createObjectStore('chunks'); dopen.result.createObjectStore('meta') }
  const ddb = await req(dopen)
  const dt = ddb.transaction(['chunks', 'meta'], 'readwrite')
  dt.objectStore('chunks').put(pattern(3).buffer, 3)
  dt.objectStore('meta').put({ size: 16 << 20, created: '2026-12-01T00:00:00.000Z' }, 'disk')
  await txDone(dt)
}

const id = await import('../identity.js')
const { usage, cloneDisk, exportDisk, importDisk, openDisk } = await import('../disks.js')
let ms = await id.machines()
const old = ms[0]
const oldDisk = await id.disk(old.disk)
check(oldDisk && oldDisk.db === 'unbox-disk-0' && oldDisk.size === 16 << 20 && oldDisk.name === 'old disk', 'an old machine\'s disk became a disk record for its existing data')
check(await usage(oldDisk) === CHUNK, 'its written chunk is there (usage 64 KiB)')

// ---- attach / detach ----
const b = await id.addMachine({ name: 'b', disk: '1M' })
const bDisk = await id.disk(b.disk)
check(bDisk && bDisk.size === 1 << 20 && bDisk.name === 'b disk', 'a new machine with a size gets a new disk of its own')
check(await rejects(id.addMachine({ name: 'c', disk: oldDisk.id }), /attached to old/), 'a disk attached to one machine can\'t go to another')
await id.removeMachine(old.n)
check(await id.disk(oldDisk.id) && !(await id.diskOwner(oldDisk.id)), 'deleting a machine keeps its disk, now free')
const c = await id.addMachine({ name: 'c', disk: oldDisk.id })
check((await id.machine(c.n)).disk === oldDisk.id, 'a free disk attaches to a new machine')
await id.attachDisk(c.n, null)
check((await id.machine(c.n)).disk === null && !(await id.diskOwner(oldDisk.id)), 'and detaches')
check(await rejects(id.removeDisk(bDisk.id), /attached to b/), 'an attached disk can\'t be deleted')
{ // a suspended machine keeps its disk
  const s = await req(indexedDB.open(id.snapshotDb(b.n), 1))
  s.close()
  check(await rejects(id.attachDisk(b.n, null), /suspended/), 'a suspended machine can\'t change its disk')
  await req(indexedDB.deleteDatabase(id.snapshotDb(b.n)))
}

// ---- clone ----
{
  const db = await openDisk(oldDisk)
  const t = db.transaction('chunks', 'readwrite')
  t.objectStore('chunks').put(pattern(200).buffer, 200)
  await txDone(t)
  db.close()
}
const copy = await cloneDisk(oldDisk)
const cdb = await openDisk(copy)
const ckeys = (await req(cdb.transaction('chunks').objectStore('chunks').getAllKeys())).sort((x, y) => x - y)
const c3 = new Uint8Array(await req(cdb.transaction('chunks').objectStore('chunks').get(3)))
cdb.close()
check(copy.name === 'old disk copy' && copy.size === oldDisk.size && copy.db !== oldDisk.db, 'clone: a new disk, same size, its own database')
check(ckeys.join() === '3,200' && c3.every((v, i) => v === pattern(3)[i]), 'clone: same chunks, same bytes')

// ---- export ----
const bytes = new Uint8Array(await new Response(exportDisk(oldDisk)).arrayBuffer())
const expect = new Uint8Array(oldDisk.size)
expect.set(pattern(3), 3 * CHUNK); expect.set(pattern(200), 200 * CHUNK)
check(bytes.length === oldDisk.size && bytes.every((v, i) => v === expect[i]), 'export: the raw image, zeros where nothing was written')
const gz = new Uint8Array(await new Response(exportDisk(oldDisk).pipeThrough(new CompressionStream('gzip'))).arrayBuffer())
check(gz.length < 100000, `export .img.gz: a 16 MiB sparse disk is ${gz.length} bytes gzipped`)

// ---- import ----
const back = await importDisk(new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip')), 'uploaded')
const bdb = await openDisk(back)
const bkeys = (await req(bdb.transaction('chunks').objectStore('chunks').getAllKeys())).sort((x, y) => x - y)
const meta = await req(bdb.transaction('meta').objectStore('meta').get('disk'))
bdb.close()
check(back.size === oldDisk.size && meta.size === oldDisk.size && (await id.disk(back.id)).size === oldDisk.size, 'import: same size in the record and the disk\'s meta')
check(bkeys.join() === '3,200', 'import: only the non-zero chunks stored')
const odd = await importDisk(new Blob([new Uint8Array((1 << 20) + 100).fill(1)]).stream(), 'odd')
check(odd.size === (1 << 20) + CHUNK, 'import: an image that isn\'t a multiple of 64 KiB is rounded up')
const before = (await id.disks()).length
check(await rejects(importDisk(new Blob([new Uint8Array(1000)]).stream(), 'tiny'), /smaller than 1 MiB/) && (await id.disks()).length === before,
  'import: under 1 MiB refused, nothing left behind')
check(await rejects(id.addDisk({ name: 'x', size: '100K' }), /at least 1M/), 'a new disk under 1M is refused')
await id.removeDisk(copy.id)
check(!(await id.disk(copy.id)) && !(await indexedDB.databases()).some(d => d.name === copy.db), 'deleting a free disk removes its record and database')

console.log(`all ${passed} passed`)
process.exit(0)
