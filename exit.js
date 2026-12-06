// exit.js: an exit for unbox machines (proof of concept: Linux, root, Node 26.1+, the optional npm dependency
// node-datachannel). It joins the mesh as an ordinary peer with an identity of its own; machines that use it send
// everything that isn't another machine to it, it puts those packets on a TUN device, and the kernel routes and NATs
// them onto the network the exit is on. Meant for a relay on a private or protected network.
//
// Two ways to run it:
//   node relay.js --exit [--exit-allow ID[,ID...] | --exit-allow-any] ...   the relay runs it and announces it: pages
//        using that relay use its exit (unless they turn that off on the landing page)
//   node exit.js --relay wss://relay.example:4000 [--allow ID[,ID...] | --allow-any] [--key exit-key.pem]
//        [--tun unbox0] [--stun stun:HOST:PORT]                            standalone, on any relay: machines use it
//        with ?exit=<address> or the landing page's exit field (the address is printed at startup)
//
// Only the identities allowed (or anyone, with allow-any) get a session. What it does to the host (undone at exit;
// the TUN goes away by itself): a TUN device with the exit's own 10.x address and so a route for 10.0.0.0/8,
// net.ipv4.ip_forward = 1, and an nftables table `ip unbox_<tun>` masquerading what comes in from the TUN. One exit
// per host (it refuses to start if another device has the 10.0.0.0/8 route). Needs `ip` and
// `nft` (and `npm install` once, for node-datachannel). No limits on where machines may go yet.
import { readFileSync, writeFileSync, existsSync, read, writeSync, chmodSync } from 'node:fs'
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

// Starts the exit; resolves { addr, ip, net, close() }. Throws (with a message for a person) if it can't.
export async function startExit ({ relay, allow = [], allowAny = false, key = 'exit-key.pem', tun = 'unbox0', stun = null, log = console.log }) {
  const [major, minor] = process.versions.node.split('.').map(Number)
  if (major < 26 || (major === 26 && minor < 1)) throw new Error(`the exit needs Node 26.1 or later (node:ffi); this is ${process.version}`)
  let RTCPeerConnection, ndc
  try { ({ RTCPeerConnection } = await import('node-datachannel/polyfill')); ndc = await import('node-datachannel') } catch {
    throw new Error('the exit needs node-datachannel (WebRTC for Node): run `npm install` in the unbox directory')
  }
  globalThis.RTCPeerConnection = RTCPeerConnection
  process.removeAllListeners('warning') // node:ffi's ExperimentalWarning
  const { DynamicLibrary, getInt32 } = await import('node:ffi')
  const { connect } = await import('./net-p2p.js')
  const { addressOf, isId, short } = await import('./identity.js')

  // identity: an Ed25519 key in a file (made on first run)
  if (!existsSync(key)) {
    const { privateKey } = generateKeyPairSync('ed25519')
    writeFileSync(key, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 })
    chmodSync(key, 0o600)
    log(`exit: made a new identity in ${key}`)
  }
  const pkey = createPrivateKey(readFileSync(key))
  const me = { id: createPublicKey(pkey).export({ format: 'jwk' }).x, sign: async bytes => new Uint8Array(sign(null, bytes, pkey)) }

  // who may use it: the allow list (no prompts, nothing stored)
  const allowed = new Set(allow)
  for (const id of allowed) if (!isId(id)) throw new Error(`exit allow list: not an identity: ${id}`)
  if (!allowed.size && !allowAny) throw new Error('the exit needs an allow list (identities) or allow-any')
  const policy = { allows: async id => allowAny || allowed.has(id), allow: async () => {}, block: async () => {}, isBlocked: async () => false }

  // the TUN device (node:ffi: open + ioctl(TUNSETIFF), IFF_TUN | IFF_NO_PI: raw IP packets)
  const libc = new DynamicLibrary(null)
  const open = libc.getFunction('open', { arguments: ['string', 'int32'], return: 'int32' })
  const ioctl = libc.getFunction('ioctl', { arguments: ['int32', 'uint64', 'buffer'], return: 'int32' }) // variadic in C
  const errnoAt = libc.getFunction('__errno_location', { arguments: [], return: 'pointer' })
  const fd = open('/dev/net/tun', 2 /* O_RDWR */)
  if (fd < 0) throw new Error(`open /dev/net/tun: errno ${getInt32(errnoAt(), 0)} (the exit needs root)`)
  const ifr = Buffer.alloc(40)
  ifr.write(tun, 0)
  ifr.writeUInt16LE(0x0001 | 0x1000, 16)
  if (ioctl(fd, 0x400454ca, ifr) < 0) throw new Error(`ioctl TUNSETIFF ${tun}: errno ${getInt32(errnoAt(), 0)}`)

  const ip = await addressOf(me.id, 0)
  const sh = (cmd, args, input) => execFileSync(cmd, args, { input, stdio: ['pipe', 'pipe', 'pipe'] }).toString()
  // one exit per host: the mesh's addresses (10.0.0.0/8) can only be routed to one TUN
  const taken = sh('ip', ['route']).split('\n').find(l => l.startsWith('10.0.0.0/8 ') && !l.includes(` dev ${tun} `))
  if (taken) throw new Error(`another exit is running on this host (${taken.trim()}): one exit per host`)
  // the NAT table is this exit's own (named after its TUN), so stopping one exit never touches another's
  const table = `unbox_${tun.replace(/[^A-Za-z0-9_]/g, '_')}`
  const removeNat = () => { try { sh('nft', ['delete', 'table', 'ip', table]) } catch {} }
  try {
    sh('ip', ['addr', 'add', `${ip}/8`, 'dev', tun])
    sh('ip', ['link', 'set', tun, 'up'])
    writeFileSync('/proc/sys/net/ipv4/ip_forward', '1')
    removeNat()
    // rules as arguments, not `nft -f -`: some nft versions (Ubuntu's) refuse a pipe ("Not a regular file: /dev/stdin")
    sh('nft', ['add', 'table', 'ip', table])
    sh('nft', ['add', 'chain', 'ip', table, 'postrouting', '{ type nat hook postrouting priority srcnat; policy accept; }'])
    sh('nft', ['add', 'rule', 'ip', table, 'postrouting', 'iifname', `"${tun}"`, 'masquerade'])
  } catch (e) { removeNat(); throw new Error(`setting up ${tun}: ${e.stderr?.toString().trim() || e.message}`) }
  // On the way out: the NAT table, then straight out with _exit(). process.exit() runs the native libraries' exit
  // handlers, and node-datachannel's can hang there (its threads), with the event loop stopped, so no timer helps.
  const _exit = libc.getFunction('_exit', { arguments: ['int32'], return: 'void' })
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.once(sig, () => {
      removeNat()
      try { (ndc.cleanup ?? ndc.default?.cleanup)?.() } catch {}
      _exit(0)
    })
  }

  // the mesh: packets for the TUN arrive as Ethernet frames for a "guest", packets from it go out as frames
  const module = await WebAssembly.compile(readFileSync(fileURLToPath(new URL('./sanstun.wasm', import.meta.url))))
  const net = await connect({
    relay: `${relay.replace(/\/+$/, '')}/`, module, me, n: 0, policy,
    log: msg => log(`exit: ${msg}`),
    ask: async () => 'ignore', // only the allow list
    onFrame: f => { try { writeSync(fd, f, 14, f.length - 14) } catch (e) { log(`exit: tun write: ${e.message}`) } },
    iceServers: stun ? [{ urls: stun }] : []
  })
  const frame = Buffer.alloc(14 + 65536)
  frame[12] = 0x08 // EtherType IPv4; the MACs don't matter to net.send
  const pump = () => read(fd, frame, 14, 65536, null, (err, n) => {
    if (err) { log(`exit: tun read: ${err.message}`); return }
    if (n > 0 && (frame[14] >> 4) === 4) net.send(frame.subarray(0, 14 + n))
    pump()
  })
  pump()
  log(`exit ${net.addr} (${ip}) on ${tun}, NAT via nftables table ip ${table}; ${allowAny ? 'anyone may use it' : `allowed: ${[...allowed].map(id => short(id)).join(', ')}`}`)
  return { addr: net.addr, ip, net, close () { net.close(); removeNat() } }
}

// ---- standalone ----
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const usage = 'usage: node exit.js --relay URL [--allow ID[,ID...] | --allow-any] [--key FILE] [--tun NAME] [--stun URL]'
  const opts = { relay: null, allow: '', 'allow-any': false, key: 'exit-key.pem', tun: 'unbox0', stun: null }
  const argv = process.argv.slice(2)
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i].startsWith('--') ? argv[i].slice(2) : null
    if (k === 'allow-any') opts[k] = true
    else if (k && k in opts && i + 1 < argv.length) opts[k] = argv[++i]
    else { console.error(usage); process.exit(1) }
  }
  if (!opts.relay) { console.error(usage); process.exit(1) }
  const log = msg => console.log(`${new Date().toISOString()} ${msg}`)
  try {
    const exit = await startExit({ relay: opts.relay, allow: opts.allow.split(',').map(s => s.trim()).filter(Boolean),
      allowAny: opts['allow-any'], key: opts.key, tun: opts.tun, stun: opts.stun, log })
    log(`machines use it with ?exit=${exit.addr} (or the exit field on the landing page)`)
  } catch (e) { console.error(e.message); process.exit(1) }
}
