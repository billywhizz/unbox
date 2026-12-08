// isolate.js: makes this page cross-origin isolated (shared memory, for machines with several CPUs).
//
// A server that sends the two headers (serve.js) has done it already. Otherwise the service worker sw.js adds them, from
// the next load on: so the first visit, and a hard reload (which goes past service workers), reload the page once. If that
// doesn't help (no service workers: a private window in some browsers, plain http), the page goes on without, and
// machines run on one CPU.
const FLAG = 'unbox-isolating' // in sessionStorage: this tab has reloaded for it

export async function isolate () {
  if (globalThis.crossOriginIsolated) { try { sessionStorage.removeItem(FLAG) } catch {} return true }
  try {
    if (!isSecureContext || !navigator.serviceWorker) return false
    if (sessionStorage.getItem(FLAG)) { sessionStorage.removeItem(FLAG); return false } // it didn't help
    await navigator.serviceWorker.register('sw.js')
    await navigator.serviceWorker.ready
    sessionStorage.setItem(FLAG, '1')
  } catch { return false }
  location.reload()
  return new Promise(() => {}) // the page is going away
}
