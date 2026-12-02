// An in-memory IndexedDB for the tests: enough of the API for identity.js, disks.js and machine.js (open with
// upgrades, object stores with or without a keyPath, get/getAll/getAllKeys/count/put/add/delete, transactions that
// complete after their requests, deleteDatabase, databases()). Values are kept by reference.
export function fakeIndexedDB () {
  const dbs = new Map() // name -> { version, stores: Map(name -> { keyPath, data: Map }) }
  const later = fn => setTimeout(fn, 0)
  function makeDb (name, rec) {
    return {
      name,
      objectStoreNames: { contains: n => rec.stores.has(n) },
      createObjectStore (n, o = {}) { rec.stores.set(n, { keyPath: o.keyPath, data: new Map() }) },
      close () {},
      transaction (names, _mode) {
        const t = { oncomplete: null, onerror: null, onabort: null, pending: 0 }
        const done = () => { if (--t.pending === 0) later(() => t.oncomplete?.()) }
        const request = fn => {
          const r = {}
          t.pending++
          later(() => { try { r.result = fn(); r.onsuccess?.() } catch (e) { r.error = e; r.onerror?.() } done() })
          return r
        }
        t.objectStore = n => {
          const st = rec.stores.get(n)
          if (!st) throw new Error(`no store ${n}`)
          const key = (v, k) => k ?? v[st.keyPath]
          return {
            get: k => request(() => st.data.get(k)),
            getAll: () => request(() => [...st.data.values()]),
            getAllKeys: () => request(() => [...st.data.keys()]),
            count: () => request(() => st.data.size),
            put: (v, k) => request(() => { st.data.set(key(v, k), v) }),
            add: (v, k) => request(() => { if (st.data.has(key(v, k))) throw new Error('ConstraintError'); st.data.set(key(v, k), v) }),
            delete: k => request(() => { st.data.delete(k) })
          }
        }
        t.pending++ // the transaction completes after its requests (and if it has none)
        later(done)
        return t
      }
    }
  }
  return {
    open (name, version = 1) {
      const r = {}
      later(() => {
        let rec = dbs.get(name)
        const old = rec?.version ?? 0
        if (!rec) { rec = { version, stores: new Map() }; dbs.set(name, rec) }
        r.result = makeDb(name, rec)
        if (version > old) { rec.version = version; r.onupgradeneeded?.({ target: r }) }
        r.onsuccess?.()
      })
      return r
    },
    deleteDatabase (name) { const r = {}; later(() => { dbs.delete(name); r.onsuccess?.() }); return r },
    databases: async () => [...dbs.keys()].map(name => ({ name, version: dbs.get(name).version }))
  }
}
