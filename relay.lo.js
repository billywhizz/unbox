// unkernel-relay: a WebSocket relay for browser unkernel guests (POC, 2026-11-29). Two kinds of connection, by path:
//   /tap (or /): Ethernet frames <-> an ephemeral TAP (below).
//   /wg: WireGuard datagrams <-> the kernel WireGuard device wgr0 (see "WireGuard" further down).
//   /mesh: signaling only, for pages that talk peer to peer (WireGuard over WebRTC data channels; see "Mesh").
//
//   ~/.lo/bin/lo $PWD/tools/unkernel-relay.js [address (172.16.0.2)] [port (8096)]
//
// /tap:
// Each WebSocket connection gets its own ephemeral TAP on the first free joos node N >= 2 (tapN, host
// 172.16.0.(4N+1)/30, guest .(4N+2); the same pool as `unkernel --net`). The TAP is tied to our fd, so it goes
// away when the connection closes or the relay dies. NAT: the nftables table `ip joos` (the one `unkernel --net` and
// joos-fire make; created at startup if missing, see "NAT") and ip_forward = 1.
//
// Protocol: after the upgrade the relay sends one text message, {"tap","node","ip","gw"}; then every binary
// message, both ways, is exactly one Ethernet frame. Frames the socket can't take right now are queued up to
// WQ_MAX bytes and dropped beyond that (L2 is lossy; the guest's TCP retransmits). Frames from the page must be
// masked (RFC 6455), unfragmented and at most 65535 bytes.
//
// No authentication, no Origin check: anything that can reach address:port gets a NATed TAP. Bind it to an
// address only your own machine reaches (172.16.0.2 is this sandbox's eth0, seen only from the user's host).
import { net } from 'lib/net.js'
import { Loop } from 'lib/loop.js'
import { Device } from 'lib/tuntap.js'
import {
  Parser, protocols, to_mac, htons16, tcp_dump, b2ipv4
} from 'lib/packet.js'
import { stringify } from 'lib/stringify.js'
import { dump } from 'lib/binary.js'

// kernel WireGuard (lib/wireguard.js, the wireguard binding: built in, or a module from ./build-module.sh wireguard).
// Checked with lo.load first: importing lib/wireguard.js without the binding would reject at top level.
const W = lo.load('wireguard') ? await import('lib/wireguard.js') : null
const { netlink } = lo.load('netlink')

const { assert, core, ptr, colors } = lo
const { AM, AY, AG, AD } = colors
const { read, write, fcntl, F_SETFL, O_NONBLOCK } = core
const { socket, bind, listen, accept, close, setsockopt, recv, send } = net
const { SOCK_STREAM, AF_INET, SOMAXCONN, SO_REUSEPORT, SOL_SOCKET, SOCKADDR_LEN, MSG_NOSIGNAL } = net.constants
const { sockaddr_in } = net.types
const EAGAIN = 11

const address = lo.args[2] || '172.16.0.2'
const port = parseInt(lo.args[3] || '8096', 10)
const RBUF = 262144        // per connection: received WebSocket bytes not yet parsed
const WQ_MAX = 1048576     // per connection: queued outgoing bytes before frames are dropped
const encoder = new TextEncoder()
const decoder = new TextDecoder()
const log = msg => console.log(`[relay] ${msg}`)

// ---- SHA-1 + base64, for Sec-WebSocket-Accept only ----
function sha1 (bytes) {
  const ml = bytes.length, n = ((ml + 9 + 63) >> 6) << 6
  const m = new Uint8Array(n); m.set(bytes); m[ml] = 0x80
  const dv = new DataView(m.buffer); dv.setUint32(n - 4, ml * 8)
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0
  const w = new Uint32Array(80)
  for (let o = 0; o < n; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + 4 * i)
    for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31) }
    let a = h0, b = h1, c = h2, d = h3, e = h4
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d
      const k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6
      const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0
      e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0
  }
  const out = new Uint8Array(20), odv = new DataView(out.buffer)
  ;[h0, h1, h2, h3, h4].forEach((h, i) => odv.setUint32(4 * i, h >>> 0))
  return out
}
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
function base64 (b) {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const x = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[x >> 18] + B64[(x >> 12) & 63] + (i + 1 < b.length ? B64[(x >> 6) & 63] : '=') + (i + 2 < b.length ? B64[x & 63] : '=')
  }
  return s
}
const ws_accept = key => base64(sha1(encoder.encode(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')))

// ---- NAT: nftables over netlink (copied from runtime/unkernel.js, itself joos-fire's host_net.rs ported; table name and
// interface prefix as parameters). ensure_nat(name, prefix): table ip <name> with a postrouting nat chain and
// iifname "<prefix>*" oifname != "<prefix>*" masquerade, made only if the table is missing (one atomic batch: add,
// delete, add, so two hosts racing end with one copy); plus ip_forward = 1. /tap uses joos's own table ip joos (tap*),
// /wg its own table ip joos_wg (wg*): --net and joos-fire never touch it.
// nf_tables netlink (uapi linux/netfilter/nfnetlink.h, nf_tables.h): nlmsghdr + nfgenmsg + attributes, as in
// joos-fire's host_net.rs.
function nft_messages () {
  const buf = []
  let seq = 0, acks = 0
  const u16 = v => [v & 0xff, (v >> 8) & 0xff]
  const u32 = v => [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]
  const be32 = v => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]
  const pad = b => { while (b.length % 4) b.push(0) }
  const attr = (b, type, data) => { b.push(...u16(4 + data.length), ...u16(type), ...data); pad(b) }
  const str = s => [...encoder.encode(s), 0]
  const nest = (b, type, inner) => {
    const start = b.length
    b.push(0, 0, 0, 0)
    inner(b)
    const len = b.length - start
    b[start] = len & 0xff; b[start + 1] = len >> 8
    const t = type | 0x8000 // NLA_F_NESTED
    b[start + 2] = t & 0xff; b[start + 3] = t >> 8
  }
  const msg = (type, flags, family, res_id, attrs) => {
    const start = buf.length
    buf.push(...new Array(16).fill(0), family, 0, (res_id >> 8) & 0xff, res_id & 0xff) // nfgenmsg: be16 res_id
    attrs(buf)
    seq++
    const hdr = [...u32(buf.length - start), ...u16(type), ...u16(flags | 1), ...u32(seq), 0, 0, 0, 0] // NLM_F_REQUEST
    for (let i = 0; i < 16; i++) buf[start + i] = hdr[i]
    if (flags & 4) acks++ // NLM_F_ACK
  }
  const NFPROTO_IPV4 = 2, NLM_F_ACK = 4
  const nft = (m, flags, attrs) => msg((10 << 8) | m, flags | NLM_F_ACK, NFPROTO_IPV4, 0, attrs) // NFNL_SUBSYS_NFTABLES
  return { buf, msg, nft, attr, nest, be32, str, get acks () { return acks } }
}

// Sends the messages, reads replies until every ack came: { data: any non-ack reply, errno: the first error }.
function nft_transact (nl, m) {
  const out = ptr(new Uint8Array(m.buf))
  if (write(nl, out.ptr, out.length) !== out.length) return { data: false, errno: lo.errno }
  const inb = ptr(new Uint8Array(65536))
  const idv = new DataView(inb.buffer)
  let acks = 0, data = false, errno = 0
  while (acks < m.acks) {
    const n = read(nl, inb.ptr, inb.length)
    if (n <= 0) return { data, errno: errno || lo.errno || 5 }
    for (let off = 0; off + 16 <= n;) {
      const len = idv.getUint32(off, true), type = idv.getUint16(off + 4, true)
      if (len < 16 || off + len > n) break
      if (type === 2) { // NLMSG_ERROR: errno 0 is an ack
        acks++
        const e = idv.getInt32(off + 16, true)
        if (e !== 0 && !errno) errno = -e
      } else data = true
      off += (len + 3) & ~3
    }
  }
  return { data, errno }
}

function nft_table_exists (nl, name) {
  const m = nft_messages()
  m.nft(1, 0, b => m.attr(b, 1, m.str(name))) // NFT_MSG_GETTABLE, NFTA_TABLE_NAME
  const { data, errno } = nft_transact(nl, m)
  if (errno === 2) return false // ENOENT
  if (errno) throw new Error(`nftables: looking up table ip ${name} failed (errno ${errno})`)
  return data
}

function nft_create_table (nl, name, prefix) {
  const m = nft_messages()
  const { attr, nest, be32, str } = m
  const table = b => attr(b, 1, str(name)) // NFTA_TABLE_NAME
  const expr = (b, name, data) => nest(b, 1, b => { attr(b, 1, str(name)); if (data) nest(b, 2, data) }) // LIST_ELEM: EXPR_NAME, EXPR_DATA
  // meta load <key> => reg 1; cmp <op> reg 1 <prefix> (a compare shorter than IFNAMSIZ is a prefix match: "tap*")
  const ifname_is_tap = (b, key, op) => {
    expr(b, 'meta', b => { attr(b, 1, be32(1)); attr(b, 2, be32(key)) }) // META_DREG reg 1, META_KEY
    expr(b, 'cmp', b => { attr(b, 1, be32(1)); attr(b, 2, be32(op)); nest(b, 3, b => attr(b, 1, [...encoder.encode(prefix)])) })
  }
  const NLM_F_CREATE = 0x400, NLM_F_APPEND = 0x800, SUBSYS = 10
  m.msg(0x10, 0, 0, SUBSYS, () => {}) // NFNL_MSG_BATCH_BEGIN
  m.nft(0, NLM_F_CREATE, table) // NEWTABLE (no-op if it exists)
  m.nft(2, 0, table) // DELTABLE
  m.nft(0, NLM_F_CREATE, table) // NEWTABLE
  m.nft(3, NLM_F_CREATE, b => { // NEWCHAIN postrouting: type nat hook postrouting priority srcnat (100)
    attr(b, 1, str(name)); attr(b, 3, str('postrouting'))
    nest(b, 4, b => { attr(b, 1, be32(4)); attr(b, 2, be32(100)) }) // HOOK: NF_INET_POST_ROUTING, NF_IP_PRI_NAT_SRC
    attr(b, 7, str('nat')) // CHAIN_TYPE
  })
  m.nft(6, NLM_F_CREATE | NLM_F_APPEND, b => { // NEWRULE
    attr(b, 1, str(name)); attr(b, 2, str('postrouting'))
    nest(b, 4, b => { // RULE_EXPRESSIONS
      ifname_is_tap(b, 6, 0) // NFT_META_IIFNAME, NFT_CMP_EQ
      ifname_is_tap(b, 7, 1) // NFT_META_OIFNAME, NFT_CMP_NEQ
      expr(b, 'masq', null)
    })
  })
  m.msg(0x11, 0, 0, SUBSYS, () => {}) // NFNL_MSG_BATCH_END
  const { errno } = nft_transact(nl, m)
  if (errno) throw new Error(`nftables: creating table ip ${name} failed (errno ${errno})`)
}

function ensure_nat (name, prefix) {
  const nl = socket(16, 3 | 0o2000000, 12) // AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER
  if (nl < 0) throw new Error(`nftables: netlink socket (errno ${lo.errno})`)
  try {
    if (!nft_table_exists(nl, name)) { nft_create_table(nl, name, prefix); log(`NAT: created table ip ${name} (iifname "${prefix}*" masquerade)`) }
  } finally { close(nl) }
  const fwd = ptr(new Uint8Array(4)), fd = core.open('/proc/sys/net/ipv4/ip_forward', 2) // O_RDWR; /proc reports size 0
  if (fd < 0) throw new Error('cannot open /proc/sys/net/ipv4/ip_forward')
  const n = read(fd, fwd.ptr, 4)
  if (n < 1 || fwd[0] !== 0x31) { const one = ptr(encoder.encode('1')); if (write(fd, one.ptr, 1) !== 1) throw new Error('cannot set ip_forward'); log('ip_forward = 1') }
  close(fd)
}

// ---- TAPs: first free joos node >= 2 ----
function make_tap () {
  for (let n = 2; n <= 63; n++) {
    if (core.access(`/sys/class/net/tap${n}`, 0) === 0) continue
    const tap = new Device(new Uint8Array(65536 + 4))
    try { tap.create(`tap${n}`, 'tap', false) } catch (e) { continue } // EBUSY: someone took it in between
    const gw = `172.16.0.${4 * n + 1}`, ip = `172.16.0.${4 * n + 2}`
    const rc = tap.setAddress(gw, 30)
    if (rc !== 0) { log(`tap${n}: setAddress ${gw}/30: ${rc}`); tap.close(); return null }
    tap.up()
    tap.nonBlocking()
    return { tap, node: n, name: `tap${n}`, ip, gw }
  }
  return null
}

// ---- WireGuard (/wg) ----
// One kernel WireGuard device for all /wg connections, made on first use: wgr0, 10.98.0.1/24, listening on :51900
// (replaced if it exists). The page is the WireGuard peer (sanstun in wasm): its first message is text,
// {"pub": "<hex public key>"}; the relay assigns it /30 node N (guest 10.98.0.(4N+2), gateway .(4N+1); the gateway
// is only a next hop: the page answers ARP for it), adds it as a peer of wgr0 (allowed IP = the guest's /32, no
// endpoint: the kernel learns it from the first authenticated packet), and replies {"mode":"wg","node","ip","gw",
// "server_pub"}. Then every binary message is one WireGuard datagram, forwarded through a UDP socket connected to
// 127.0.0.1:51900; the relay never sees plaintext and the page can't choose where its datagrams go. On close the
// peer is removed. Internet: table ip joos_wg (iifname "wg*" masquerade), made with wgr0 if missing ("NAT").
const WG_DEV = 'wgr0', WG_PORT = 51900
const hexkey = b => Array.from(b, v => v.toString(16).padStart(2, '0')).join('')
const wg_nodes = new Set()
let wg_dev = null // { pub_hex }
function wg_device () {
  if (wg_dev) return wg_dev
  if (!W) { log('/wg: no wireguard binding (./build-module.sh wireguard in repos/lo)'); return null }
  const { wireguard } = W
  wireguard.delete(WG_DEV)
  const priv = ptr(new Uint8Array(32)), pub = ptr(new Uint8Array(32))
  wireguard.genprivKey(priv.ptr); wireguard.genpubKey(pub.ptr, priv.ptr)
  const d = new W.Device()
  d.name = WG_DEV
  d.flags = W.WGDEVICE_HAS_PRIVATE_KEY | W.WGDEVICE_HAS_LISTEN_PORT
  d.port = WG_PORT
  d.privkey.set(priv)
  if (wireguard.add(WG_DEV) !== 0 || wireguard.set(d.ptr) !== 0) { log(`/wg: creating ${WG_DEV} failed (errno ${lo.errno})`); return null }
  if (netlink.set_address(netlink.RTM_NEWADDR, WG_DEV, '10.98.0.1', 24) !== 0) { log('/wg: set_address failed'); return null }
  const s = socket(AF_INET, net.SOCK_DGRAM, 0)
  const up = netlink.device_up(s, WG_DEV)
  close(s)
  if (up !== 0) { log('/wg: device_up failed'); return null }
  try { ensure_nat('joos_wg', 'wg') } catch (e) { log(`/wg: ${e.message}`); return null }
  wg_dev = { pub_hex: hexkey(pub) }
  log(`/wg: ${WG_DEV} 10.98.0.1/24 :${WG_PORT}, public key ${wg_dev.pub_hex}`)
  return wg_dev
}
// adds (or with remove, removes) the page's key as a peer of wgr0
function wg_peer (pub, ip, remove = false) {
  const a = new W.AllowedIP()
  a.family = AF_INET; a.address4 = ip; a.cidr = 32
  const p = new W.Peer()
  p.flags = remove ? (W.WGPEER_REMOVE_ME | W.WGPEER_HAS_PUBLIC_KEY) : (W.WGPEER_HAS_PUBLIC_KEY | W.WGPEER_REPLACE_ALLOWEDIPS)
  p.pubkey.set(pub)
  if (!remove) { p.firstip = a.ptr; p.lastip = a.ptr }
  const d = new W.Device()
  d.name = WG_DEV
  d.flags = 0 // peers only: keep the device's key, port and other peers
  d.first = p.ptr; d.last = p.ptr
  const rc = W.wireguard.set(d.ptr)
  void [a, p, d] // alive until set returns
  return rc
}
function wg_setup (c, text) {
  let pub = null
  try { const m = JSON.parse(text); if (/^[0-9a-f]{64}$/.test(m.pub)) pub = Uint8Array.from(m.pub.match(/../g), h => parseInt(h, 16)) } catch {}
  if (!pub) { conn_close(c, '/wg: first message must be {"pub": "<64 hex digits>"}'); return }
  const w = wg_attach(c, pub)
  if (!w) return
  const hello = frame(1, encoder.encode(JSON.stringify({ mode: 'wg', node: w.node, ip: w.ip, gw: w.gw, server_pub: w.server_pub })))
  conn_send(c, hello, 0, hello.length)
  log(`/wg node ${w.node}: guest ${w.ip} gw ${w.gw}, page key ${hexkey(pub).slice(0, 16)}...`)
}
// The page's key as a peer of wgr0 with the next /wg node's address, and the connection's UDP socket to wgr0:
// c.wg, or null (the connection is closed). Used by /wg and by /mesh with "exit": "wg".
function wg_attach (c, pub) {
  const dev = wg_device()
  if (!dev) { conn_close(c, '/wg: no WireGuard device'); return null }
  let n = 1
  while (wg_nodes.has(n) && n <= 63) n++
  if (n > 63) { conn_close(c, '/wg: no free node'); return null }
  const ip = `10.98.0.${4 * n + 2}`, gw = `10.98.0.${4 * n + 1}`
  if (wg_peer(pub, ip) !== 0) { conn_close(c, `/wg: adding the peer failed (errno ${lo.errno})`); return null }
  const u = socket(AF_INET, net.SOCK_DGRAM, 0)
  assert(u > 2)
  assert(net.connect(u, sockaddr_in('127.0.0.1', WG_PORT).ptr, 16) === 0, `/wg: connect: ${lo.errno}`)
  assert(fcntl(u, F_SETFL, O_NONBLOCK) === 0)
  wg_nodes.add(n)
  c.wg = { node: n, ip, gw, pub, udp: u, buf: ptr(new Uint8Array(65536 + 4)), server_pub: dev.pub_hex }
  by_udp.set(u, c)
  assert(loop.add(u, on_udp, Loop.Readable) === 0)
  return c.wg
}
// a datagram from wgr0: one binary message (read at offset 4 of the buffer, the header goes in front)
function on_udp (fd) {
  const c = by_udp.get(fd)
  if (!c) return
  const b = c.wg.buf
  for (;;) {
    const n = recv(fd, b.ptr + 4, 65535, 0)
    if (n <= 0) break
    let off
    if (n < 126) { off = 2; b[2] = 0x82; b[3] = n } else { off = 0; b[0] = 0x82; b[1] = 126; b[2] = n >> 8; b[3] = n & 0xff }
    conn_send(c, b, off, n + 4 - off)
    if (c.closed) return
    c.tx++
  }
}

// ---- Mesh (/mesh): signaling for peer-to-peer WireGuard over WebRTC (POC, 2026-11-29) ----
// No traffic goes through the relay and nothing here needs root. A page sends {"pub": "<hex key>"} first; it gets
// node N on the mesh network (guest 10.97.0.(4N+2), gateway .(4N+1): a next hop the page answers ARP for) in the hello
// {"mode":"mesh","node","ip","gw"}, and every member gets {"type":"peers","peers":[{node,pub,ip}]} whenever someone
// joins or leaves. {"type":"signal","to":N,"data":...} is forwarded to node N as {"type":"signal","from","data"}
// (SDP offers/answers, ICE candidates). The relay vouches for keys and addresses: fine for your own tabs only.
// With {"pub", "exit": "wg"} the page is also a /wg peer of wgr0 on the same WebSocket (binary messages), and its
// mesh address is its /wg address (10.98.0.x); the hello then has "exit": "wg" and "server_pub".
const mesh = new Map() // node -> conn
function mesh_text (c, obj) { const f = frame(1, encoder.encode(JSON.stringify(obj))); conn_send(c, f, 0, f.length) }
function mesh_broadcast () {
  const peers = [...mesh.values()].map(m => ({ node: m.mesh.node, pub: m.mesh.pub, ip: m.mesh.ip }))
  for (const m of mesh.values()) mesh_text(m, { type: 'peers', peers })
}
function mesh_message (c, text) {
  let m = null
  try { m = JSON.parse(text) } catch {}
  if (!m) { conn_close(c, '/mesh: not JSON'); return }
  if (!c.mesh) {
    if (!/^[0-9a-f]{64}$/.test(m.pub ?? '')) { conn_close(c, '/mesh: first message must be {"pub": "<64 hex digits>"}'); return }
    let n = 1
    while (mesh.has(n) && n <= 63) n++
    if (n > 63) { conn_close(c, '/mesh: no free node'); return }
    // "exit": "wg": also a peer of wgr0 (the default route: internet, TAP guests, the fallback for mesh peers with
    // no WebRTC path), its WireGuard datagrams as binary messages on this same WebSocket, and the /wg address used
    // in the mesh too (one address on both paths)
    let w = null
    if (m.exit === 'wg') { w = wg_attach(c, Uint8Array.from(m.pub.match(/../g), h => parseInt(h, 16))); if (!w) return }
    c.mesh = { node: n, pub: m.pub, ip: w ? w.ip : `10.97.0.${4 * n + 2}`, gw: w ? w.gw : `10.97.0.${4 * n + 1}` }
    mesh.set(n, c)
    mesh_text(c, { mode: 'mesh', node: n, ip: c.mesh.ip, gw: c.mesh.gw, ...(w ? { exit: 'wg', server_pub: w.server_pub } : {}) })
    log(`/mesh node ${n}: ${c.mesh.ip}${w ? ` (exit via wgr0, /wg node ${w.node})` : ''}, key ${m.pub.slice(0, 16)}...`)
    mesh_broadcast()
    return
  }
  if (m.type === 'signal') {
    const to = mesh.get(m.to)
    if (to) mesh_text(to, { type: 'signal', from: c.mesh.node, data: m.data })
  }
}

// ---- connections ----
const conns = new Map() // socket fd -> conn
const by_tap = new Map() // tap fd -> conn
const by_udp = new Map() // /wg: UDP socket fd -> conn

function conn_close (c, why) {
  if (c.closed) return
  c.closed = true
  loop.remove(c.fd); close(c.fd); conns.delete(c.fd)
  if (c.net) {
    loop.remove(c.net.tap.fd); by_tap.delete(c.net.tap.fd); c.net.tap.close()
    log(`${c.net.name} closed (${why}): ${c.tx} frames to the page, ${c.rx} from it, ${c.dropped} dropped`)
  }
  if (c.wg) { // /wg, or /mesh with an exit
    loop.remove(c.wg.udp); by_udp.delete(c.wg.udp); close(c.wg.udp)
    wg_peer(c.wg.pub, c.wg.ip, true)
    wg_nodes.delete(c.wg.node)
    log(`/wg node ${c.wg.node} closed (${why}): ${c.tx} datagrams to the page, ${c.rx} from it, ${c.dropped} dropped`)
  }
  if (c.mesh) {
    mesh.delete(c.mesh.node)
    log(`/mesh node ${c.mesh.node} closed (${why})`)
    mesh_broadcast()
  }
  if (!c.net && !c.wg && !c.mesh) log(`connection closed ${c.mode ? 'before its setup' : 'before upgrade'} (${why})`)
}

// Sends header+payload already laid out contiguously at [p, p+len) in memory `buf` (a ptr()'d Uint8Array);
// queues what the socket won't take.
function conn_send (c, buf, off, len) {
  if (c.wq_len) {
    if (c.wq_len + len > WQ_MAX) { c.dropped++; return }
    c.wq.set(buf.subarray(off, off + len), c.wq_len); c.wq_len += len
    return
  }
  const n = send(c.fd, buf.ptr + off, len, MSG_NOSIGNAL)
  if (n === len) return
  if (n < 0 && lo.errno !== EAGAIN) { conn_close(c, `send errno ${lo.errno}`); return }
  const sent = n < 0 ? 0 : n
  c.wq.set(buf.subarray(off + sent, off + len), 0); c.wq_len = len - sent
  loop.modify(c.fd, on_socket, Loop.ReadableWritable, on_socket_error)
}
function flush (c) {
  const n = send(c.fd, c.wq.ptr, c.wq_len, MSG_NOSIGNAL)
  if (n < 0) { if (lo.errno !== EAGAIN) conn_close(c, `send errno ${lo.errno}`); return }
  c.wq.copyWithin(0, n, c.wq_len); c.wq_len -= n
  if (!c.wq_len) loop.modify(c.fd, on_socket, Loop.Readable, on_socket_error)
}

// one server frame (unmasked, FIN) from a string or bytes
function frame (opcode, payload) {
  const len = payload.length, hl = len < 126 ? 2 : 4
  const f = ptr(new Uint8Array(hl + len))
  f[0] = 0x80 | opcode
  if (hl === 2) f[1] = len
  else { f[1] = 126; f[2] = len >> 8; f[3] = len & 0xff }
  f.set(payload, hl)
  return f
}

// TAP readable: every frame goes out as one binary message. The frame is read at offset 4 of the TAP buffer
// so its header fits in front of it without a copy.
function on_tap (fd) {
  const c = by_tap.get(fd)
  if (!c) return
  const b = c.net.tap.buffer
/*
  const { parse } = new Parser(b)
  const packet = parse(65535, true)
  const { offset, frame, header } = packet
  console.log(stringify({ offset, frame, header }))
*/
  for (;;) {
    const n = read(fd, b.ptr + 4, 65535)
    if (n <= 0) break
    let off
    if (n < 126) { off = 2; b[2] = 0x82; b[3] = n } else { off = 0; b[0] = 0x82; b[1] = 126; b[2] = n >> 8; b[3] = n & 0xff }

//    console.log(`${AM}tap${AD} -> ${AY}guest${AD}`)
//    const packet_data = b.subarray(4, 4 + n)
//    console.log(dump(packet_data))
/*
    const { parse } = new Parser(packet_data)
    const packet = parse(packet_data.length, true)
    const { offset, frame, header } = packet
    console.log(stringify({ offset, frame, header }))
    const src_mac = to_mac(frame.source)
    const dst_mac = to_mac(frame.dest)
    if (frame.protocol === 'IPv4' && header.protocol === protocols.TCP) {
      const [src_ip, dst_ip] = [b2ipv4(header.source), b2ipv4(header.dest)]
      if (src_ip === ip || dst_ip === ip) {
        if (!filter_ip || (src_ip === filter_ip || dst_ip === filter_ip)) {
          console.log(`\n${tcp_dump(packet)}`)
        }
      } else {
        console.log(`${AM}Eth  ${AD}: ${AM}${src_mac}${AD} -> ${AM}${dst_mac}${AD}`)
        console.log(dump(packet_data), false)
      }
    } else {
      console.log(`${AM}Eth  ${AD}: ${AM}${src_mac}${AD} -> ${AM}${dst_mac}${AD}`)
      console.log(dump(packet_data), false)
    }
*/
    conn_send(c, b, off, n + 4 - off)
    if (c.closed) return
    c.tx++
  }
}

function upgrade (c) {
  const end = c.rb.subarray(0, c.rlen).findIndex((v, i, a) => v === 13 && a[i + 1] === 10 && a[i + 2] === 13 && a[i + 3] === 10)
  if (end < 0) { if (c.rlen > 16384) conn_close(c, 'request too large'); return false }
  const head = decoder.decode(c.rb.subarray(0, end))
  const key = /^sec-websocket-key:\s*(\S+)/im.exec(head)
  if (!/^GET /.test(head) || !key || !/^upgrade:\s*websocket/im.test(head)) {
    const r = ptr(encoder.encode('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'))
    send(c.fd, r.ptr, r.length, MSG_NOSIGNAL)
    conn_close(c, 'not a WebSocket upgrade')
    return false
  }
  const path = (/^GET (\S+)/.exec(head)[1] || '/').split('?')[0]
  if (path === '/wg' || path === '/mesh') {
    c.mode = path.slice(1) // set up by the page's first (text) message: wg_setup / mesh_message
    const r = ptr(encoder.encode(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${ws_accept(key[1])}\r\n\r\n`))
    conn_send(c, r, 0, r.length)
    const consumed = end + 4
    c.rb.copyWithin(0, consumed, c.rlen); c.rlen -= consumed
    return true
  }
  if (path !== '/' && path !== '/tap') {
    const r = ptr(encoder.encode('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'))
    send(c.fd, r.ptr, r.length, MSG_NOSIGNAL)
    conn_close(c, `unknown path ${path}`)
    return false
  }
  c.mode = 'tap'
  const nt = make_tap()
  if (!nt) {
    const r = ptr(encoder.encode('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'))
    send(c.fd, r.ptr, r.length, MSG_NOSIGNAL)
    conn_close(c, 'no free joos node')
    return false
  }
  c.net = nt
  const r = ptr(encoder.encode(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${ws_accept(key[1])}\r\n\r\n`))
  conn_send(c, r, 0, r.length)
  const hello = frame(1, encoder.encode(JSON.stringify({ tap: nt.name, node: nt.node, ip: nt.ip, gw: nt.gw })))
  conn_send(c, hello, 0, hello.length)
  by_tap.set(nt.tap.fd, c)
  assert(loop.add(nt.tap.fd, on_tap, Loop.Readable) === 0)
  const consumed = end + 4
  c.rb.copyWithin(0, consumed, c.rlen); c.rlen -= consumed
  log(`${nt.name}: guest ${nt.ip} gw ${nt.gw}`)
  return true
}

// Parses complete client frames in rb; binary ones are unmasked in place and written to the TAP.
function frames (c) {
  const b = c.rb
  let p = 0
  while (c.rlen - p >= 2) {
    const op = b[p] & 0x0f, fin = b[p] & 0x80, masked = b[p + 1] & 0x80
    let len = b[p + 1] & 0x7f, hl = 2
    if (len === 126) { if (c.rlen - p < 4) break; len = (b[p + 2] << 8) | b[p + 3]; hl = 4 } else if (len === 127) { conn_close(c, 'frame > 65535 bytes'); return }
    if (!masked || !fin) { conn_close(c, masked ? 'fragmented frame' : 'unmasked client frame'); return }
    if (c.rlen - p < hl + 4 + len) break
    const k = p + hl, d = k + 4
    for (let i = 0; i < len; i++) b[d + i] ^= b[k + (i & 3)]
    if (c.mode === 'mesh') {
      if (op === 1) { mesh_message(c, decoder.decode(b.subarray(d, d + len))); if (c.closed) return }
      else if (op === 2 && c.wg) { if (send(c.wg.udp, b.ptr + d, len, 0) === len) c.rx++; else c.dropped++ } // to wgr0
      else if (op === 8) { const f = frame(8, b.subarray(d, d + Math.min(len, 2))); conn_send(c, f, 0, f.length); conn_close(c, 'close frame'); return }
      else if (op === 9) { const f = frame(10, b.subarray(d, d + len)); conn_send(c, f, 0, f.length) }
      p = d + len
      continue
    }
    if (c.mode === 'wg') {
      if (op === 1 && !c.wg) { wg_setup(c, decoder.decode(b.subarray(d, d + len))); if (c.closed) return }
      else if (op === 2 && c.wg) { if (send(c.wg.udp, b.ptr + d, len, 0) === len) c.rx++; else c.dropped++ }
      else if (op === 8) { const f = frame(8, b.subarray(d, d + Math.min(len, 2))); conn_send(c, f, 0, f.length); conn_close(c, 'close frame'); return }
      else if (op === 9) { const f = frame(10, b.subarray(d, d + len)); conn_send(c, f, 0, f.length) }
      p = d + len
      continue
    }
    if (op === 2) {

//    console.log(`${AY}guest${AD} -> ${AM}tap${AD}`)
//    const packet_data = b.subarray(d, d + len)
//    console.log(dump(packet_data))


      if (write(c.net.tap.fd, b.ptr + d, len) === len) c.rx++; else c.dropped++
    } else if (op === 8) { const f = frame(8, b.subarray(d, d + Math.min(len, 2))); conn_send(c, f, 0, f.length); conn_close(c, 'close frame'); return }
    else if (op === 9) { const f = frame(10, b.subarray(d, d + len)); conn_send(c, f, 0, f.length) }
    p = d + len
  }
  if (p) { b.copyWithin(0, p, c.rlen); c.rlen -= p }
}

function on_socket (fd) {
  const c = conns.get(fd)
  if (!c) return
  if (c.wq_len) { flush(c); if (c.closed) return }
  const n = recv(fd, c.rb.ptr + c.rlen, RBUF - c.rlen, 0)
  if (n === 0) { conn_close(c, 'peer closed'); return }
  if (n < 0) { if (lo.errno !== EAGAIN) conn_close(c, `recv errno ${lo.errno}`); return }
  c.rlen += n
  if (!c.mode && !upgrade(c)) return
  frames(c)
  if (!c.closed && c.rlen === RBUF) conn_close(c, 'receive buffer full')
}
function on_socket_error (fd) { const c = conns.get(fd); if (c) conn_close(c, 'socket error/hangup') }

function on_connect (sfd) {
  const fd = accept(sfd, 0, 0)
  if (fd < 0) return
  assert(fcntl(fd, F_SETFL, O_NONBLOCK) === 0)
  const c = { fd, rb: ptr(new Uint8Array(RBUF)), rlen: 0, wq: ptr(new Uint8Array(WQ_MAX)), wq_len: 0, mode: null, net: null, wg: null, mesh: null, closed: false, tx: 0, rx: 0, dropped: 0 }
  conns.set(fd, c)
  assert(loop.add(fd, on_socket, Loop.Readable, on_socket_error) === 0)
}

// ---- main ----
try { ensure_nat('joos', 'tap') } catch (e) { log(`warning: ${e.message}: /tap guests may not reach beyond the sandbox`) }
const loop = new Loop()
const sfd = socket(AF_INET, SOCK_STREAM, 0)
assert(sfd > 2)
assert(!setsockopt(sfd, SOL_SOCKET, SO_REUSEPORT, net.on.ptr, 4))
assert(bind(sfd, sockaddr_in(address, port).ptr, SOCKADDR_LEN) === 0, () => `bind ${address}:${port} failed (errno ${lo.errno})`)
assert(listen(sfd, SOMAXCONN) === 0)
assert(loop.add(sfd, on_connect, Loop.Readable) === 0)
log(`listening on ws://${address}:${port}/tap, /wg and /mesh`)
while (loop.poll() > 0) {}
