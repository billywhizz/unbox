// disks.js: what's on a disk. A disk (its record: identity.js) is an IndexedDB database of its own: store "chunks"
// (64 KiB chunks keyed by index; a missing chunk reads as zeros, and machine.js deletes all-zero ones) and store
// "meta" ({ size, created } under "disk"). machine.js reads and writes it as the machine's kwblk disk.
//
//   usage(rec)                  bytes stored (written chunks x 64 KiB)
//   cloneDisk(rec, name)        a new disk with the same contents -> its record
//   exportDisk(rec)             a ReadableStream of the raw disk image (zeros for unwritten chunks): pipe it through
//                               CompressionStream('gzip') for a .img.gz (a sparse disk compresses to almost nothing)
//   importDisk(stream, name)    a new disk from a raw image stream (decompress first for .gz); the size is the image's,
//                               rounded up to 64 KiB
import { addDisk, removeDisk, DISK_CHUNK } from './identity.js'

const req = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error) })
const txDone = t => new Promise((resolve, reject) => { t.oncomplete = () => resolve(); t.onerror = t.onabort = () => reject(t.error) })

export async function openDisk (rec) {
  const open = indexedDB.open(rec.db, 1)
  open.onupgradeneeded = () => { open.result.createObjectStore('chunks'); open.result.createObjectStore('meta') }
  const db = await req(open)
  // a disk made here and never booted has no meta yet: give it one (machine.js does the same at first boot)
  if (!await req(db.transaction('meta').objectStore('meta').get('disk'))) {
    const t = db.transaction('meta', 'readwrite')
    t.objectStore('meta').put({ size: rec.size, created: rec.created }, 'disk')
    await txDone(t)
  }
  return db
}
const keys = async db => (await req(db.transaction('chunks').objectStore('chunks').getAllKeys())).sort((a, b) => a - b)

export async function usage (rec) {
  const db = await openDisk(rec)
  const n = await req(db.transaction('chunks').objectStore('chunks').count())
  db.close()
  return n * DISK_CHUNK
}

// Copies chunks from one disk database to another, a batch per transaction.
async function copyChunks (from, to, ks) {
  for (let i = 0; i < ks.length; i += 64) {
    const batch = ks.slice(i, i + 64)
    const src = from.transaction('chunks').objectStore('chunks')
    const vals = await Promise.all(batch.map(k => req(src.get(k))))
    const t = to.transaction('chunks', 'readwrite')
    batch.forEach((k, j) => t.objectStore('chunks').put(vals[j], k))
    await txDone(t)
  }
}

export async function cloneDisk (rec, name) {
  const copy = await addDisk({ name: name || `${rec.name} copy`, size: rec.size })
  try {
    const from = await openDisk(rec), to = await openDisk(copy)
    await copyChunks(from, to, await keys(from))
    from.close(); to.close()
  } catch (e) { await removeDisk(copy.id).catch(() => {}); throw e }
  return copy
}

export function exportDisk (rec) {
  let db = null, present = null, next = 0
  const chunks = rec.size / DISK_CHUNK
  const zeros = new Uint8Array(DISK_CHUNK)
  return new ReadableStream({
    async start () { db = await openDisk(rec); present = new Set(await keys(db)) },
    async pull (controller) {
      if (next >= chunks) { db.close(); controller.close(); return }
      const i = next++
      if (!present.has(i)) { controller.enqueue(zeros.slice()); return }
      const v = await req(db.transaction('chunks').objectStore('chunks').get(i))
      controller.enqueue(new Uint8Array(v))
    },
    cancel () { db?.close() }
  }, { highWaterMark: 4 })
}

export async function importDisk (stream, name) {
  const rec = await addDisk({ name, size: DISK_CHUNK * 16 }) // the real size is set at the end
  const db = await openDisk(rec)
  const buf = new Uint8Array(DISK_CHUNK)
  let fill = 0, index = 0, pending = new Map()
  const flush = async () => {
    if (!pending.size) return
    const t = db.transaction('chunks', 'readwrite')
    for (const [k, v] of pending) t.objectStore('chunks').put(v, k)
    pending = new Map()
    await txDone(t)
  }
  const chunkDone = async () => {
    if (buf.some(b => b !== 0)) pending.set(index, buf.slice().buffer) // all-zero chunks aren't stored
    index++; fill = 0
    if (pending.size >= 64) await flush()
  }
  try {
    const reader = stream.getReader()
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      let off = 0
      while (off < value.length) {
        const n = Math.min(DISK_CHUNK - fill, value.length - off)
        buf.set(value.subarray(off, off + n), fill)
        fill += n; off += n
        if (fill === DISK_CHUNK) await chunkDone()
      }
    }
    if (fill) { buf.fill(0, fill); await chunkDone() } // round up to 64 KiB
    await flush()
    if (index < 16) throw new Error('the image is smaller than 1 MiB')
    // the real size, in the record and the disk's meta
    const size = index * DISK_CHUNK
    const t = db.transaction('meta', 'readwrite')
    t.objectStore('meta').put({ size, created: rec.created }, 'disk')
    await txDone(t)
    db.close()
    const { setDiskSize } = await import('./identity.js')
    await setDiskSize(rec.id, size)
    return { ...rec, size }
  } catch (e) { db.close(); await removeDisk(rec.id).catch(() => {}); throw e }
}
