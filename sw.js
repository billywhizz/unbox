// sw.js: a service worker that makes unbox's pages cross-origin isolated, which browsers ask for before they allow shared
// memory (machines with several CPUs). That takes two response headers on the pages and on the scripts of their workers,
// and GitHub Pages can't send any. isolate.js installs it.
//
// Everything else goes to the network and the HTTP cache as if this weren't here: Chrome keeps a compiled kernel.wasm
// with its HTTP cache entry, which a response made here wouldn't have.
addEventListener('install', () => skipWaiting())
addEventListener('activate', e => e.waitUntil(clients.claim()))
addEventListener('fetch', e => {
  const { request } = e
  if (new URL(request.url).origin !== location.origin) return
  if (request.mode !== 'navigate' && request.destination !== 'worker') return
  e.respondWith((async () => {
    const r = await fetch(request)
    if (r.type === 'opaqueredirect' || r.status === 0) return r
    const headers = new Headers(r.headers)
    headers.set('cross-origin-opener-policy', 'same-origin')
    headers.set('cross-origin-embedder-policy', 'require-corp')
    return new Response(r.body, { status: r.status, statusText: r.statusText, headers })
  })())
})
