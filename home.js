// home.js: the landing page. This browser's identity (create, back up, restore), its machines (create, open in a new
// tab, delete; running or not from the machines' Web Locks), the allow-list, the relay setting, and "connect to" for
// a shared machine link (?peer=<id>.<n>[&relay=...]).
import {
  identity, createIdentity, restoreIdentity, machines, addMachine, removeMachine, peers, disallow, block, forget,
  renamePeer, setting, setSetting, addressOf, parseAddr, short, suspendedMachines, DEFAULT_RELAY, MACHINES
} from './identity.js'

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

async function machinesSection (me, list) {
  const live = await running()
  const asleep = await suspendedMachines()
  const rows = await Promise.all(list.map(async m => {
    const on = live.has(m.n)
    return h('tr', {},
      h('td', {}, String(m.n)),
      h('td', {}, m.name),
      h('td.ip', {}, me ? await addressOf(me.id, m.n) : '-'),
      h('td', {}, `${m.mem} MiB`),
      h('td', {}, m.disk ?? h('span.dim', {}, 'none')),
      h('td', {}, on ? h('span.ok', {}, 'running') : asleep.has(m.n) ? h('span.warn', {}, 'suspended') : h('span.dim', {}, 'stopped')),
      h('td', {},
        h('button', { disabled: on || !me, onclick: () => openMachine(m.n) }, asleep.has(m.n) && !on ? 'resume' : 'open'),
        h('button', {
          disabled: !me,
          onclick: run(async () => {
            const u = new URL('./', location.href)
            u.searchParams.set('peer', `${me.id}.${m.n}`)
            if (params.get('relay')) u.searchParams.set('relay', params.get('relay'))
            await navigator.clipboard.writeText(String(u))
            errorEl.textContent = ''
            alert(`Copied the link for ${m.name}:\n${u}`)
          })
        }, 'copy link'),
        h('button.danger', {
          disabled: on,
          onclick: run(async () => {
            if (!confirm(`Delete ${m.name}${m.disk ? ' and its disk' : ''}?`)) return
            await removeMachine(m.n)
            await render()
          })
        }, 'delete')))
  }))
  const name = h('input', { placeholder: 'name', size: 14 })
  const mem = h('select', {}, [32, 64, 128, 256, 512, 1024].map(v => h('option', { value: v, selected: v === 64 }, `${v} MiB`)))
  const disk = h('select', {}, [['', 'no disk'], ['256M', '256M disk'], ['512M', '512M disk'], ['1G', '1G disk']].map(([v, t]) => h('option', { value: v }, t)))
  const add = h('button', {
    onclick: run(async () => {
      await addMachine({ name: name.value.trim(), mem: Number(mem.value), disk: disk.value || null })
      await render()
    })
  }, 'new machine')
  return [h('h2', {}, 'machines'),
    list.length
      ? h('table', {}, h('tr', {}, ['#', 'name', 'address', 'memory', 'disk', '', ''].map(t => h('th', {}, t))), rows)
      : h('p.dim', {}, 'no machines yet'),
    h('p', {}, name, mem, disk, add, h('span.dim', {}, ' a disk lives in this browser (IndexedDB) and survives restarts'))]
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

async function relaySection () {
  const saved = await setting('relay')
  const input = h('input', { value: saved ?? '', placeholder: DEFAULT_RELAY, size: 40 })
  return [h('h2', {}, 'relay'),
    h('p', {}, input,
      h('button', { onclick: run(async () => { await setSetting('relay', input.value.trim() || null); await render() }) }, 'save'),
      h('span.dim', {}, params.get('relay') ? ` this link uses ${params.get('relay')}` : ` in use: ${saved || DEFAULT_RELAY}`)),
    h('p.dim', {}, 'Signaling only: machines find each other through it, then talk directly. Run your own: node relay.js'),
    ...await exitSection()]
}

async function exitSection () {
  const saved = await setting('exit')
  const relayExit = (await setting('relayExit')) !== false
  const input = h('input', { value: saved ?? '', placeholder: 'an exit\'s address (<id>.0), or empty', size: 52 })
  const box = h('input', { type: 'checkbox', checked: relayExit, onchange: run(async e => { await setSetting('relayExit', e.target.checked); await render() }) })
  return [h('h2', {}, 'exit'),
    h('p', {}, h('label', {}, box, ' use the relay\'s exit when it has one'),
      h('span.dim', {}, ' (relay.js --exit: its operator sees that traffic; only for a relay you trust)')),
    h('p', {}, input,
      h('button', {
        onclick: run(async () => {
          const v = input.value.trim()
          if (v && !parseAddr(v)) throw new Error(`not a machine address: ${v}`)
          await setSetting('exit', v || null)
          await render()
        })
      }, 'save'),
      h('span.dim', {}, saved ? ` in use: ${short(saved)} (instead of the relay's)` : ' or a particular exit (node exit.js) by its address')),
    h('p.dim', {}, 'An exit carries everything that isn\'t another machine: the network it runs on, and the internet if ' +
      'that network has it. Without one, machines only reach each other. Machines read this when they start.')]
}

// ---- page ----

let rendering = false
async function render () {
  if (rendering) return
  rendering = true
  try {
    const me = await identity()
    const list = await machines()
    const sections = [
      ...await identitySection(me),
      ...await connectSection(me, list),
      ...await machinesSection(me, list),
      ...await peersSection(await peers()),
      ...await relaySection(),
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
