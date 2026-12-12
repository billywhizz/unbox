// home.js: the landing page. This browser's identity (create, back up, restore), its machines (create, open in a new
// tab, delete; running or not from the machines' Web Locks; attach a disk), its disks (new, rename, clone, download as
// .img.gz, upload an .img or .img.gz, delete), the allow-list, the relay setting, and "connect to" for
// a shared machine link (?peer=<id>.<n>[&relay=...]).
import {
  identity, createIdentity, restoreIdentity, machines, addMachine, removeMachine, peers, disallow, block, forget,
  renamePeer, setting, setSetting, addressOf, parseAddr, short, suspendedMachines, DEFAULT_RELAY, MACHINES, normalizeRelay, relayUrl, shareLink,
  disks, addDisk, removeDisk, renameDisk, attachDisk, setCpus
} from './identity.js'
import { usage, cloneDisk, exportDisk, importDisk } from './disks.js'
import { isolate } from './isolate.js'

await isolate() // may reload the page, once; here too, so that machine tabs opened from here stay reachable by name

const app = document.getElementById('app')
const errorEl = document.getElementById('error')
const params = new URLSearchParams(location.search)
const peerParam = params.get('peer')
const target = parseAddr(peerParam)

// h('tag.class', { props }, ...children): a tiny DOM builder
function h (spec, props = {}, ...children) {
  const [tag, ...classes] = spec.split('.')
  const el = document.createElement(tag)
  if (classes.length) el.className = classes.join(' ')
  for (const [k, v] of Object.entries(props ?? {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v)
    else if (k in el) el[k] = v
    else el.setAttribute(k, v)
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c)
  return el
}
const run = fn => async (...a) => { errorEl.textContent = ''; try { await fn(...a) } catch (e) { errorEl.textContent = e.message; console.error(e) } }

function download (name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/json' })), download: name })
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 10000)
}
const readFile = file => new Promise((resolve, reject) => { const r = new FileReader(); r.onload = () => resolve(r.result); r.onerror = () => reject(r.error); r.readAsText(file) })

async function running () {
  const { held } = await navigator.locks.query()
  return new Set(held.map(l => /^unbox-machine-(\d+)$/.exec(l.name)?.[1]).filter(Boolean).map(Number))
}

// "connect" with the machine already running: its tab knocks (machine.js listens on the BroadcastChannel "unbox")
const bc = new BroadcastChannel('unbox')
async function connectFrom (n, peer) {
  if (!(await running()).has(n)) { openMachine(n, peer); return }
  const acked = await new Promise(resolve => {
    const t = setTimeout(() => { bc.removeEventListener('message', on); resolve(false) }, 2000)
    function on (e) { if (e.data?.type === 'knocking' && e.data.n === n) { clearTimeout(t); bc.removeEventListener('message', on); resolve(true) } }
    bc.addEventListener('message', on)
    bc.postMessage({ type: 'knock', n, peer })
  })
  if (!acked) throw new Error(`machine ${n} is running but didn't answer (is its network up?)`)
  alert(`Machine ${n} is knocking on ${short(peer)}: switch to its tab to see the connection.`)
}

function openMachine (n, peer = null) {
  const u = new URL('machine.html', location.href)
  u.searchParams.set('n', n)
  if (peer) u.searchParams.set('peer', peer)
  if (params.get('relay')) u.searchParams.set('relay', params.get('relay'))
  window.open(u, `unbox-machine-${n}`)
}

// ---- sections ----

function identityForms (replacing) {
  const pass = h('input', { type: 'password', placeholder: 'passphrase for the backup', size: 28 })
  const create = h('button', {
    onclick: run(async () => {
      if (replacing && !confirm('Replace this identity? Peers that allowed the old one won\'t know the new one.')) return
      if (!pass.value && !confirm('No passphrase, so no backup: clearing this site\'s data would lose the identity for good. Continue?')) return
      if (pass.value && pass.value.length < 8) throw new Error('use a passphrase of at least 8 characters')
      const { me, backup } = await createIdentity(pass.value || null)
      if (backup) download(`unbox-identity-${me.id.slice(0, 8)}.json`, backup)
      await render()
    })
  }, replacing ? 'new identity' : 'create identity')
  const file = h('input', { type: 'file', accept: '.json,application/json' })
  const rpass = h('input', { type: 'password', placeholder: 'its passphrase', size: 20 })
  const restore = h('button', {
    onclick: run(async () => {
      if (!file.files[0]) throw new Error('choose a backup file first')
      if (replacing && !confirm('Replace this identity with the one in the backup?')) return
      await restoreIdentity(await readFile(file.files[0]), rpass.value)
      await render()
    })
  }, 'restore')
  return [
    h('p', {}, pass, create, h('span.dim', {}, ' the backup (an encrypted file) downloads once, now')),
    h('p', {}, h('span.dim', {}, 'or restore a backup: '), file, rpass, restore)
  ]
}

async function identitySection (me) {
  if (!me) {
    return [h('h2', {}, 'identity'),
      h('div.box.alert', {}, h('p', {}, 'This browser has no identity yet. It is a key pair that never leaves the browser; ' +
        'its public key names your machines and lets peers check who they talk to.'), ...identityForms(false))]
  }
  const details = h('details', {}, h('summary.dim', {}, 'replace or restore'), ...identityForms(true))
  return [h('h2', {}, 'identity'),
    h('p', {}, h('span.id', {}, me.id)),
    h('p.dim', {}, `created ${me.created.slice(0, 19).replace('T', ' ')}; machines ${me.id.slice(0, 8)}..0 to ..${MACHINES - 1}, ` +
      `addresses ${await addressOf(me.id, 0)}/28`),
    details]
}

async function connectSection (me, list) {
  if (!peerParam) return []
  if (!target) return [h('h2', {}, 'connect'), h('p.bad', {}, `not a machine address: ${peerParam}`)]
  const select = h('select', {}, list.map(m => h('option', { value: m.n }, `${m.n}: ${m.name}`)))
  return [h('h2', {}, 'connect'),
    h('div.box', {},
      h('p', {}, 'Connect to ', h('span.id', {}, short(peerParam)), ' at ', h('span.ip', {}, await addressOf(target.id, target.n)),
        target.id === me?.id ? h('span.dim', {}, ' (one of your own machines)') : null),
      !me ? h('p.warn', {}, 'Make an identity first (above).')
        : !list.length ? h('p.warn', {}, 'Make a machine first (below).')
          : h('p', {}, 'from ', select, h('button', { onclick: run(() => connectFrom(Number(select.value), peerParam)) }, 'connect'),
            h('span.dim', {}, ' opens the machine; the other side is asked, unless it already allows you'))
    )]
}

const CPUS = [1, 2, 4, 8]
const cpuOptions = now => [...new Set([...CPUS, now])].sort((a, b) => a - b).map(v => h('option', { value: v, selected: v === now }, `${v} CPU${v === 1 ? '' : 's'}`))
const SIZES = ['256M', '512M', '1G', '2G', '4G']
const mib = n => n >= 1 << 30 ? `${(n / (1 << 30)).toFixed(n % (1 << 30) ? 1 : 0)}G` : `${Math.round(n / (1 << 20))}M`

async function machinesSection (me, list, allDisks) {
  const live = await running()
  const asleep = await suspendedMachines()
  const byId = new Map(allDisks.map(d => [d.id, d]))
  const free = allDisks.filter(d => !list.some(m => m.disk === d.id))
  const rows = await Promise.all(list.map(async m => {
    const on = live.has(m.n)
    const attached = m.disk ? byId.get(m.disk) : null
    // a stopped machine can change its disk and CPUs; a running or suspended one can't
    const diskCell = on || asleep.has(m.n)
      ? (attached ? attached.name : h('span.dim', {}, 'none'))
      : h('select', {
        onchange: run(async e => { await attachDisk(m.n, e.target.value || null); await render() })
      }, h('option', { value: '' }, 'no disk'),
      ...(attached ? [h('option', { value: attached.id, selected: true }, attached.name)] : []),
      ...free.map(d => h('option', { value: d.id }, `${d.name} (${mib(d.size)})`)))
    const cpus = m.cpus ?? 1
    const cpuCell = on || asleep.has(m.n) ? String(cpus) : h('select', { onchange: run(async e => { await setCpus(m.n, Number(e.target.value)); await render() }) }, ...cpuOptions(cpus))
    return h('tr', {},
      h('td', {}, String(m.n)),
      h('td', {}, m.name),
      h('td.ip', {}, me ? await addressOf(me.id, m.n) : '-'),
      h('td', {}, `${m.mem} MiB`),
      h('td', {}, cpuCell),
      h('td', {}, diskCell),
      h('td', {}, on ? h('span.ok', {}, 'running') : asleep.has(m.n) ? h('span.warn', {}, 'suspended') : h('span.dim', {}, 'stopped')),
      h('td', {},
        h('button', { disabled: on || !me, onclick: () => openMachine(m.n) }, asleep.has(m.n) && !on ? 'resume' : 'open'),
        h('button', {
          disabled: !me,
          onclick: run(async () => {
            const u = shareLink(`${me.id}.${m.n}`, await relayUrl(params))
            await navigator.clipboard.writeText(String(u))
            errorEl.textContent = ''
            alert(`Copied the link for ${m.name}:\n${u}`)
          })
        }, 'copy link'),
        h('button.danger', {
          disabled: on,
          onclick: run(async () => {
            if (!confirm(`Delete ${m.name}?${attached ? ` Its disk, ${attached.name}, is kept (under disks).` : ''}`)) return
            await removeMachine(m.n)
            await render()
          })
        }, 'delete')))
  }))
  const name = h('input', { placeholder: 'name', size: 14 })
  const mem = h('select', {}, [32, 64, 128, 256, 512, 1024].map(v => h('option', { value: v, selected: v === 64 }, `${v} MiB`)))
  const cpus = h('select', { title: globalThis.crossOriginIsolated ? '' : 'this browser allows one CPU here (the page is not cross-origin isolated)' }, ...cpuOptions(1))
  const disk = h('select', {}, h('option', { value: '' }, 'no disk'),
    ...SIZES.map(v => h('option', { value: v }, `new ${v} disk`)),
    ...free.map(d => h('option', { value: d.id }, `${d.name} (${mib(d.size)})`)))
  const add = h('button', {
    onclick: run(async () => {
      await addMachine({ name: name.value.trim(), mem: Number(mem.value), cpus: Number(cpus.value), disk: disk.value || null })
      await render()
    })
  }, 'new machine')
  return [h('h2', {}, 'machines'),
    list.length
      ? h('table', {}, h('tr', {}, ['#', 'name', 'address', 'memory', 'CPUs', 'disk', '', ''].map(t => h('th', {}, t))), rows)
      : h('p.dim', {}, 'no machines yet'),
    h('p', {}, name, mem, cpus, disk, add, h('span.dim', {}, ' a disk lives in this browser (IndexedDB) and survives restarts'))]
}

async function disksSection (list, allDisks) {
  const owners = new Map(list.filter(m => m.disk).map(m => [m.disk, m]))
  const rows = await Promise.all(allDisks.map(async d => {
    const owner = owners.get(d.id)
    const used = await usage(d).catch(() => 0)
    return h('tr', {},
      h('td', {}, h('input', { value: d.name, size: 16, onchange: run(async e => { await renameDisk(d.id, e.target.value.trim() || d.name); await render() }) })),
      h('td', {}, mib(d.size)),
      h('td.dim', {}, `${mib(used)} written`),
      h('td', {}, owner ? owner.name : h('span.dim', {}, 'free')),
      h('td', {},
        h('button', { title: 'a new disk with the same contents', onclick: run(async () => { status('cloning…'); await cloneDisk(d); await render() }) }, 'clone'),
        h('button', { title: 'the raw disk image, gzipped (gunzip: an ext4 image)', onclick: run(() => downloadDisk(d)) }, 'download'),
        h('button.danger', {
          disabled: !!owner,
          onclick: run(async () => { if (confirm(`Delete the disk ${d.name} and everything on it?`)) { await removeDisk(d.id); await render() } })
        }, 'delete')))
  }))
  const name = h('input', { placeholder: 'name', size: 14 })
  const size = h('select', {}, SIZES.map(v => h('option', { value: v, selected: v === '1G' }, v)))
  const file = h('input', { type: 'file', accept: '.img,.gz,.raw,application/gzip' })
  return [h('h2', {}, 'disks'),
    allDisks.length
      ? h('table', {}, h('tr', {}, ['name', 'size', 'stored', 'machine', ''].map(t => h('th', {}, t))), rows)
      : h('p.dim', {}, 'no disks yet'),
    h('p', {}, name, size, h('button', { onclick: run(async () => { await addDisk({ name: name.value.trim(), size: size.value }); await render() }) }, 'new disk'),
      h('span.dim', {}, ' formatted (ext2) by the first machine that boots with it')),
    h('p', {}, h('span.dim', {}, 'upload a disk image (.img, or .img.gz): '), file,
      h('button', { onclick: run(async () => { if (!file.files[0]) throw new Error('choose an image file first'); await uploadDisk(file.files[0]); await render() }) }, 'upload'))]
}

const status = msg => { errorEl.textContent = ''; app.querySelector('.busy')?.remove(); app.prepend(h('p.busy.warn', {}, msg)) }
async function downloadDisk (d) {
  status(`compressing ${d.name}…`)
  const blob = await new Response(exportDisk(d).pipeThrough(new CompressionStream('gzip'))).blob()
  const a = h('a', { href: URL.createObjectURL(blob), download: `${d.name.replace(/[^\w.-]+/g, '-')}.img.gz` })
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 60000)
  status(`${d.name}: ${mib(d.size)} disk, ${(blob.size / 1048576).toFixed(1)} MiB compressed`)
}
async function uploadDisk (f) {
  status(`reading ${f.name}…`)
  const gz = /\.gz$/i.test(f.name)
  const stream = gz ? f.stream().pipeThrough(new DecompressionStream('gzip')) : f.stream()
  const d = await importDisk(stream, f.name.replace(/(\.img)?(\.gz)?$/i, ''))
  status(`${d.name}: a ${mib(d.size)} disk`)
}

async function peersSection (list) {
  if (!list.length) return [h('h2', {}, 'allowed peers'), h('p.dim', {}, 'nobody yet: a peer is added when you allow its knock, or knock on it')]
  const names = new Map((await machines()).map(m => [m.n, m.name]))
  return [h('h2', {}, 'allowed peers'),
    h('table', {}, h('tr', {}, ['identity', 'name', 'may connect to', '', ''].map(t => h('th', {}, t))),
      list.map(p => h('tr', {},
        h('td.id', { title: p.id }, short(p.id)),
        h('td', {}, h('input', { value: p.name ?? '', placeholder: 'a name for it', size: 14, onchange: run(e => renamePeer(p.id, e.target.value.trim())) })),
        h('td', {}, p.blocked ? h('span.bad', {}, 'blocked')
          : p.machines.length ? p.machines.map(n => h('button', { title: 'take it away', onclick: run(async () => { await disallow(p.id, n); await render() }) }, `${names.get(n) ?? `#${n}`} ×`))
            : h('span.dim', {}, 'nothing')),
        h('td', {}, p.blocked ? null : h('button.danger', { onclick: run(async () => { await block(p.id); await render() }) }, 'block')),
        h('td', {}, h('button', { onclick: run(async () => { await forget(p.id); await render() }) }, 'forget')))))]
}

async function relaySection (me) {
  const saved = await setting('relay')
  const input = h('input', {
    value: saved ?? '', placeholder: `e.g. ${DEFAULT_RELAY} (empty: the default)`, size: 44,
    title: 'Your relay\'s address: host:port (a local IP address needs no certificate), or ws://, wss:// or https://host:port'
  })
  return [h('h2', {}, 'relay'),
    h('p', {}, input,
      h('button', {
        onclick: run(async () => {
          const v = input.value.trim()
          const url = v ? normalizeRelay(v) : null
          if (v && !url) throw new Error(`not a relay address: ${v} (try wss://host:port)`)
          await setSetting('relay', url)
          await render()
        })
      }, 'save'),
      h('span.dim', {}, params.get('relay') ? ` this link uses ${params.get('relay')}` : ` in use: ${saved || DEFAULT_RELAY}`)),
    h('p.dim', {}, 'Signaling only: machines find each other through it, then talk directly. Run your own: node relay.js (it prints a link to open)'),
    ...await exitSection(me)]
}

async function exitSection (me) {
  const saved = await setting('exit')
  const relayExit = (await setting('relayExit')) !== false
  const exitMesh = (await setting('exitMesh')) === true
  const input = h('input', {
    value: saved ?? '', placeholder: 'e.g. Qm3x…(43 characters)…k9Zs.0, or empty for the relay\'s exit', size: 52,
    title: 'Only for a standalone exit (node exit.js), which prints its address when it starts: <identity>.0. ' +
      'Not a URL: for the relay\'s own exit leave this empty and tick the box above.'
  })
  const box = h('input', { type: 'checkbox', checked: relayExit, onchange: run(async e => { await setSetting('relayExit', e.target.checked); await render() }) })
  const meshBox = h('input', { type: 'checkbox', checked: exitMesh, onchange: run(async e => { await setSetting('exitMesh', e.target.checked); await render() }) })
  return [h('h2', {}, 'exit'),
    h('p', {}, h('label', {}, box, ' use the relay\'s exit when it has one'),
      h('span.dim', {}, ' (relay.js --exit: its operator sees that traffic; only for a relay you trust)')),
    h('p', {}, h('label', {}, meshBox, ' reach other machines through the exit when there\'s no direct link'),
      h('span.dim', {}, ' (off: only direct links, so a broken one shows; on: the exit relays it, and sees it. A machine link can say ?exitmesh=1 or 0)')),
    h('p', {}, input,
      h('button', {
        onclick: run(async () => {
          const v = input.value.trim()
          if (v && /^[a-z]+:\/\/|:\d+\/?$/i.test(v)) {
            throw new Error(`${v} looks like a relay: put it in the relay field above, leave this empty and tick "use the relay's exit"`)
          }
          if (v && !parseAddr(v)) throw new Error(`not an exit address: ${v} (an exit prints it at start: <identity>.0)`)
          await setSetting('exit', v || null)
          await render()
        })
      }, 'save'),
      h('span.dim', {}, saved ? ` in use: ${short(saved)} (instead of the relay's)` : ' or a particular exit (node exit.js) by its address')),
    h('p.dim', {}, 'An exit carries everything that isn\'t another machine: the network it runs on, and the internet if ' +
      'that network has it. Without one, machines only reach each other. Machines read this when they start.'),
    h('p.dim', {}, 'An exit only serves identities it allows. ', me
      ? ['Yours is ', h('code', { title: 'select to copy' }, me.id), ': its operator adds it with relay.js --exit-allow (or exit.js --allow).']
      : 'Make an identity first (above): its operator adds it with relay.js --exit-allow (or exit.js --allow).')]
}

// ---- page ----

let rendering = false
async function render () {
  if (rendering) return
  rendering = true
  try {
    const me = await identity()
    const list = await machines()
    const allDisks = await disks()
    const sections = [
      ...await identitySection(me),
      ...await connectSection(me, list),
      ...await machinesSection(me, list, allDisks),
      ...await disksSection(list, allDisks),
      ...await peersSection(await peers()),
      ...await relaySection(me),
      h('h2', {}, 'about'),
      h('p.dim', {}, 'Source, licences and how to run your own: ', h('a', { href: 'https://github.com/billywhizz/unbox' }, 'github.com/billywhizz/unbox'))
    ]
    app.replaceChildren(...sections)
  } finally { rendering = false }
}

// running/stopped changes while this page is open: refresh that column only when it changes
let lastLive = ''
setInterval(run(async () => {
  const now = [...await running()].sort().join(',')
  if (now !== lastLive && !app.contains(document.activeElement)) { lastLive = now; await render() }
}), 2000)

try {
  await render()
  lastLive = [...await running()].sort().join(',')
} catch (e) {
  app.replaceChildren(h('p.bad', {}, e.message))
}
