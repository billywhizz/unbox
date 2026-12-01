// Network backend for host2.js: WireGuard in the page. The guest sees a normal Ethernet segment; this backend is
// its gateway. It answers the guest's ARP itself (every address it asks for is at GW_MAC), strips the Ethernet
// header from IPv4 frames and encrypts the IP packets with sanstun (sanstun_capi.wasm, the wasm32-wasip1 build of
// repos/lo/lib/sanstun/capi), and does the reverse for decrypted packets. IPv6 and anything else is dropped.
// WireGuard datagrams travel as binary WebSocket messages to tools/unkernel-relay.js's /wg path, which forwards them
// to the kernel WireGuard device wgr0 on the sandbox: the relay only ever sees ciphertext.
// Runs in a browser or in Node 22 (WebSocket, crypto.getRandomValues, performance.now).
//
//   const net = await connect({ url: 'ws://host:8096/wg', module: <WebAssembly.Module>, onFrame (frame) {}, log })
//   net.ip, net.gw         the guest's address and gateway (joos_ip / joos_gw)
//   net.send(frame)        one Ethernet frame from the guest (a Uint8Array; not kept after the call)
//   net.stats, net.close()
// A backend calls onFrame(frame) with every Ethernet frame for the guest (a fresh Uint8Array).

const GW_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01] // the made-up gateway (locally administered)
const ETH_IPV4 = 0x0800, ETH_ARP = 0x0806
const QUEUE_MAX = 64 // IP packets held while no session exists
const hex = b => Array.from(b, v => v.toString(16).padStart(2, '0')).join('')
const unhex = s => Uint8Array.from(s.match(/../g), h => parseInt(h, 16))
const dec = new TextDecoder()

// sanstun in wasm: one instance, our buffers in pages added to its memory
export function sanstun (module, log) { // also used by net-mesh.js
  let mem = null
  const u8 = () => new Uint8Array(mem.buffer)
  const dv = () => new DataView(mem.buffer)
  const t0 = performance.now()
  const now = () => BigInt(Math.floor((performance.now() - t0) * 1e6)) + 1_000_000_000n
  const unix = () => BigInt(Date.now()) * 1_000_000n
  const wasi = {
    random_get (p, n) { for (let o = 0; o < n; o += 65536) crypto.getRandomValues(u8().subarray(p + o, p + Math.min(n, o + 65536))); return 0 },
    environ_get () { return 0 },
    environ_sizes_get (pc, ps) { dv().setUint32(pc, 0, true); dv().setUint32(ps, 0, true); return 0 },
    clock_time_get (id, _prec, out) { dv().setBigUint64(out, id === 0 ? unix() : now(), true); return 0 },
    fd_write (fd, iovs, n, nw) {
      let s = 0
      for (let i = 0; i < n; i++) {
        const p = dv().getUint32(iovs + 8 * i, true), l = dv().getUint32(iovs + 8 * i + 4, true)
        log(`sanstun: ${dec.decode(u8().slice(p, p + l))}`); s += l
      }
      dv().setUint32(nw, s, true); return 0
    },
    proc_exit (c) { throw new Error(`sanstun: proc_exit ${c}`) }
  }
  const x = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi }).exports
  mem = x.memory
  x._initialize()
  let top = mem.grow(4) * 65536
  const b = {}
  for (const [k, n] of Object.entries({ seed: 32, pub: 32, key: 32, src: 16, out: 148, out_len: 4, tid: 4, peer_pub: 32,
    msg: 128, err: 4, times: 16, dgram: 65536, wire: 2048, wire_len: 4, plain: 65536, plain_len: 4, pt: 2048 })) {
    b[k] = top; top += (n + 7) & ~7
  }
  u8().set([127, 0, 0, 1], b.src) // the datagram source sanstun is told about (cookie bookkeeping only)
  crypto.getRandomValues(u8().subarray(b.seed, b.seed + 32))
  const iface = x.st_interface_new(b.seed, now(), unix(), 0, 0)
  if (!iface) throw new Error('sanstun: interface_new failed')
  u8().fill(0, b.seed, b.seed + 32)
  x.st_interface_public(iface, b.pub)
  const u32 = a => dv().getUint32(a, true)
  const out = () => u8().subarray(b.out, b.out + u32(b.out_len))
  return { x, b, u8, now, iface, u32, out, pub: u8().slice(b.pub, b.pub + 32) }
}

export async function connect ({ url, module, onFrame, log = () => {} }) {
  const s = sanstun(module, log)
  const { x, b, u8, now, u32, out } = s
  const stats = { tx: 0, rx: 0, arp: 0, dropped: 0, queued: 0, handshakes: 0, errors: 0 }
  let tunnel = 0, established = false, guestMac = null, guestIp = null, timer = null
  const queue = []
  const ws = new WebSocket(url)
  ws.binaryType = 'arraybuffer'
  const wsSend = bytes => { if (ws.readyState === 1 && ws.bufferedAmount < 4 << 20) ws.send(bytes); else stats.dropped++ }

  function events () {
    for (;;) {
      const ev = x.st_tunnel_poll_event(tunnel, b.out, b.out_len, b.times)
      if (ev === 0) return
      if (ev === 1 || ev === 2) wsSend(out()) // a handshake initiation / keepalive to send
      else if (ev === 3) {
        if (!established) log(`wireguard: session established (${++stats.handshakes})`)
        established = true
        while (queue.length) encrypt(queue.shift())
      } else if (ev === 4) { established = false; log('wireguard: session expired, new handshake'); initiate(true) }
    }
  }
  function initiate (restart = false) { if (x.st_tunnel_initiate(tunnel, restart ? 1 : 0, now(), b.out, b.out_len) === 1) wsSend(out()) }
  function encrypt (ip) {
    u8().set(ip, b.pt)
    const rc = x.st_tunnel_encapsulate(tunnel, b.pt, ip.length, b.wire, 2048, now(), b.wire_len)
    if (rc === 0) { wsSend(u8().subarray(b.wire, b.wire + u32(b.wire_len))); stats.tx++; return }
    if (rc === -11) { // no session yet: hold the packet, make sure a handshake is under way
      established = false
      if (queue.length < QUEUE_MAX) { queue.push(ip.slice()); stats.queued++ } else stats.dropped++
      initiate()
      return
    }
    stats.errors++
  }
  // an IP packet from the tunnel -> an Ethernet frame for the guest
  function deliver (ip) {
    if (!guestMac || (ip[0] >> 4) !== 4) { stats.dropped++; return }
    const len = Math.min((ip[2] << 8) | ip[3], ip.length) // sanstun pads the plaintext to 16 bytes
    const f = new Uint8Array(14 + len)
    f.set(guestMac, 0); f.set(GW_MAC, 6); f[12] = ETH_IPV4 >> 8; f[13] = ETH_IPV4 & 0xff
    f.set(ip.subarray(0, len), 14)
    stats.rx++
    onFrame(f)
  }
  function onDatagram (d) {
    u8().set(d, b.dgram)
    const kind = x.st_interface_receive(s.iface, b.src, 51900, 0, b.dgram, d.length, now(), b.msg, b.tid, b.peer_pub, b.out, b.out_len)
    if (kind === 1 || kind === 2) { if (x.st_tunnel_handle(tunnel, b.msg, now(), b.out, b.out_len) === 1) wsSend(out()) }
    else if (kind === 3) x.st_tunnel_handle(tunnel, b.msg, now(), b.out, b.out_len)
    else if (kind === 4) {
      const rc = x.st_tunnel_decapsulate(tunnel, b.msg, b.dgram, d.length, b.plain, 65536, now(), b.plain_len)
      if (rc === 0) deliver(u8().slice(b.plain, b.plain + u32(b.plain_len)))
      else if (rc !== 1) stats.errors++ // 1: a keepalive
    } else if (kind === 5) wsSend(out())
    else stats.errors++
    events()
  }

  const hello = await new Promise((resolve, reject) => {
    ws.onerror = () => reject(new Error(`wireguard relay ${url}: connection failed`))
    ws.onclose = () => { clearInterval(timer); log(`wireguard relay closed: ${JSON.stringify(stats)}`); reject(new Error(`wireguard relay ${url} closed`)) }
    ws.onopen = () => ws.send(JSON.stringify({ pub: hex(s.pub) }))
    ws.onmessage = e => {
      if (typeof e.data === 'string') { resolve(JSON.parse(e.data)); return }
      if (tunnel) onDatagram(new Uint8Array(e.data))
    }
  })
  if (hello.mode !== 'wg') throw new Error(`wireguard relay: unexpected hello ${JSON.stringify(hello)}`)
  guestIp = hello.ip.split('.').map(Number)
  u8().set(unhex(hello.server_pub), b.key)
  tunnel = x.st_tunnel_new(s.iface, b.key, 0, 0, now(), b.err)
  if (!tunnel) throw new Error(`sanstun: tunnel_new failed (${new DataView(u8().buffer).getInt32(b.err, true)})`)
  initiate()
  timer = setInterval(() => { x.st_tunnel_handle_timeout(tunnel, now()); events() }, 250)
  log(`wireguard: node ${hello.node}, guest ${hello.ip} gw ${hello.gw}, server key ${hello.server_pub.slice(0, 16)}...`)

  return {
    ip: hello.ip, gw: hello.gw, stats,
    send (frame) {
      if (frame.length < 14) return
      if (!guestMac) guestMac = frame.slice(6, 12)
      const type = (frame[12] << 8) | frame[13]
      if (type === ETH_IPV4) {
        const len = Math.min((frame[16] << 8) | frame[17], frame.length - 14) // frames can be padded to 60 bytes
        encrypt(frame.subarray(14, 14 + len))
      } else if (type === ETH_ARP && frame.length >= 42 && frame[20] === 0 && frame[21] === 1) { // ARP request
        const tpa = frame.subarray(38, 42)
        if (guestIp.every((v, i) => v === tpa[i])) return // the guest probing its own address
        const r = new Uint8Array(42)
        r.set(frame.subarray(6, 12), 0); r.set(GW_MAC, 6); r[12] = 0x08; r[13] = 0x06
        r.set([0, 1, 8, 0, 6, 4, 0, 2], 14) // Ethernet, IPv4, reply
        r.set(GW_MAC, 22); r.set(tpa, 28) // "tpa is at GW_MAC"
        r.set(frame.subarray(22, 28), 32); r.set(frame.subarray(28, 32), 38)
        stats.arp++
        queueMicrotask(() => onFrame(r))
      } else stats.dropped++
    },
    close () { clearInterval(timer); ws.close() }
  }
}
