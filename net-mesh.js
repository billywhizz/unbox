// Network backend for host2.js (?net=mesh): peer-to-peer WireGuard over WebRTC data channels (POC, 2026-11-29).
// tools/unkernel-relay.js's /mesh path is the meeting point only: it gives this page a mesh address (10.97.0.(4N+2)),
// sends the list of peers (node, public key, address) and forwards WebRTC signaling (SDP, ICE candidates). Traffic
// goes directly between pages: one RTCPeerConnection + one unreliable data channel (ordered: false,
// maxRetransmits: 0: UDP-like) per peer, one sanstun tunnel per peer on this page's single interface, one WireGuard
// datagram per message. No WireGuard device anywhere, no internet: packets for addresses that aren't peers are
// dropped. The guest's side is as with net-wg.js: the page is its made-up gateway (ARP answered here, Ethernet
// header off/on), and decrypted packets must come from the peer's own address (cryptokey routing).
// ?stun=stun:HOST:PORT adds a STUN server (two tabs on one machine or LAN don't need one).
// exit: 'wg' (?exit=wg): also a WireGuard tunnel to the sandbox's wgr0 over the same WebSocket (binary messages) as the
// default route: the internet, TAP guests, and the fallback for any mesh peer whose data channel isn't open (wgr0
// routes between its peers). The relay then gives one address (10.98.0.x) used on both paths.
//
//   const net = await connect({ url: 'ws://host:8096/mesh', module, onFrame, log, iceServers })
//   net.ip, net.gw, net.send(frame), net.stats, net.peers, net.close()
import { sanstun } from './net-wg.js'

const GW_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
const QUEUE_MAX = 64
const hex = b => Array.from(b, v => v.toString(16).padStart(2, '0')).join('')
const unhex = s => Uint8Array.from(s.match(/../g), h => parseInt(h, 16))
const ipnum = s => s.split('.').reduce((a, v) => (a << 8) | Number(v), 0) >>> 0

export async function connect ({ url, module, onFrame, log = () => {}, iceServers = [], exit = null }) {
  const s = sanstun(module, log)
  const { x, b, u8, now, u32, out } = s
  const myPub = hex(s.pub)
  const stats = { tx: 0, rx: 0, arp: 0, dropped: 0, noroute: 0, queued: 0, handshakes: 0, errors: 0 }
  const peers = new Map() // node -> peer
  const byTunnel = new Map() // sanstun tunnel id -> peer
  const byIp = new Map() // address (u32) -> peer
  let me = null, guestMac = null, guestIp = null, timer = null, exitPeer = null

  const ws = new WebSocket(url)
  ws.binaryType = 'arraybuffer'
  const signal = (to, data) => ws.send(JSON.stringify({ type: 'signal', to, data }))

  // ---- per peer: tunnel + WebRTC ----
  function addPeer ({ node, pub, ip }) {
    u8().set(unhex(pub), b.key)
    const tunnel = x.st_tunnel_new(s.iface, b.key, 0, 0, now(), b.err)
    if (!tunnel) { log(`mesh: tunnel_new for node ${node} failed`); return }
    const p = { node, pub, ip, tunnel, pc: null, dc: null, open: false, established: false, queue: [], pending: [], offerer: myPub < pub }
    peers.set(node, p)
    byTunnel.set(x.st_tunnel_id(tunnel), p)
    byIp.set(ipnum(ip), p)
    p.pc = new RTCPeerConnection({ iceServers })
    p.pc.onicecandidate = e => { if (e.candidate) signal(node, { candidate: e.candidate.toJSON() }) }
    p.pc.onconnectionstatechange = () => log(`mesh: node ${node} (${ip}) ${p.pc.connectionState}`)
    if (p.offerer) { // the smaller key makes the offer: no glare
      useChannel(p, p.pc.createDataChannel('wg', { ordered: false, maxRetransmits: 0 }))
      p.pc.createOffer().then(o => p.pc.setLocalDescription(o)).then(() => signal(node, { sdp: p.pc.localDescription.toJSON() }))
        .catch(e => log(`mesh: offer to node ${node}: ${e}`))
    } else p.pc.ondatachannel = e => useChannel(p, e.channel)
    log(`mesh: peer node ${node} ${ip}, key ${pub.slice(0, 16)}... (${p.offerer ? 'we offer' : 'they offer'})`)
  }
  function useChannel (p, dc) {
    p.dc = dc
    dc.binaryType = 'arraybuffer'
    dc.onopen = () => {
      p.open = true
      log(`mesh: data channel to node ${p.node} open`)
      if (p.offerer) initiate(p) // one side starts the handshake
    }
    dc.onclose = () => { p.open = false; p.established = false }
    dc.onmessage = e => onDatagram(p, new Uint8Array(e.data))
  }
  function removePeer (p) {
    p.pc?.close()
    x.st_tunnel_free(p.tunnel)
    peers.delete(p.node); byIp.delete(ipnum(p.ip))
    for (const [id, q] of byTunnel) if (q === p) byTunnel.delete(id)
    log(`mesh: node ${p.node} left`)
  }
  async function onSignal (from, data) {
    const p = peers.get(from)
    if (!p) return
    try {
      if (data.sdp) {
        await p.pc.setRemoteDescription(data.sdp)
        for (const c of p.pending.splice(0)) await p.pc.addIceCandidate(c)
        if (data.sdp.type === 'offer') {
          await p.pc.setLocalDescription(await p.pc.createAnswer())
          signal(from, { sdp: p.pc.localDescription.toJSON() })
        }
      } else if (data.candidate) {
        if (p.pc.remoteDescription) await p.pc.addIceCandidate(data.candidate)
        else p.pending.push(data.candidate) // before the offer/answer: hold it
      }
    } catch (e) { log(`mesh: signaling with node ${from}: ${e}`) }
  }

  // ---- WireGuard on the data channels ----
  const dcSend = (p, bytes) => {
    if (p === exitPeer) { if (ws.readyState === 1 && ws.bufferedAmount < 4 << 20) ws.send(bytes); else stats.dropped++; return }
    if (p.open && p.dc.bufferedAmount < 1 << 20) p.dc.send(bytes); else stats.dropped++
  }
  function initiate (p, restart = false) { if (x.st_tunnel_initiate(p.tunnel, restart ? 1 : 0, now(), b.out, b.out_len) === 1) dcSend(p, out()) }
  function events (p) {
    for (;;) {
      const ev = x.st_tunnel_poll_event(p.tunnel, b.out, b.out_len, b.times)
      if (ev === 0) return
      if (ev === 1 || ev === 2) dcSend(p, out())
      else if (ev === 3) {
        if (!p.established) { stats.handshakes++; log(`mesh: WireGuard session with node ${p.node} (${p.ip}) established`) }
        p.established = true
        while (p.queue.length) encrypt(p, p.queue.shift())
      } else if (ev === 4) { p.established = false; initiate(p, true) }
    }
  }
  function encrypt (p, ip) {
    u8().set(ip, b.pt)
    const rc = x.st_tunnel_encapsulate(p.tunnel, b.pt, ip.length, b.wire, 2048, now(), b.wire_len)
    if (rc === 0) { dcSend(p, u8().subarray(b.wire, b.wire + u32(b.wire_len))); stats.tx++; return }
    if (rc === -11) { // no session yet
      if (p.queue.length < QUEUE_MAX) { p.queue.push(ip.slice()); stats.queued++ } else stats.dropped++
      if (p.open) initiate(p)
      return
    }
    stats.errors++
  }
  function onDatagram (p, d) {
    u8().set(d, b.dgram)
    const kind = x.st_interface_receive(s.iface, b.src, 51820, 0, b.dgram, d.length, now(), b.msg, b.tid, b.peer_pub, b.out, b.out_len)
    // a handshake initiation names its sender's key; everything else names the tunnel
    const q = kind === 1 ? [...peers.values(), exitPeer].find(v => v && v.pub === hex(u8().subarray(b.peer_pub, b.peer_pub + 32))) : byTunnel.get(u32(b.tid))
    if (kind === 5) { dcSend(p, out()); return }
    if (!q || q !== p) { stats.errors++; return } // a datagram for another peer's tunnel on this channel
    if (kind === 1 || kind === 2) { if (x.st_tunnel_handle(p.tunnel, b.msg, now(), b.out, b.out_len) === 1) dcSend(p, out()) }
    else if (kind === 3) x.st_tunnel_handle(p.tunnel, b.msg, now(), b.out, b.out_len)
    else if (kind === 4) {
      const rc = x.st_tunnel_decapsulate(p.tunnel, b.msg, b.dgram, d.length, b.plain, 65536, now(), b.plain_len)
      if (rc === 0) deliver(p, u8().slice(b.plain, b.plain + u32(b.plain_len)))
      else if (rc !== 1) stats.errors++
    } else stats.errors++
    events(p)
  }
  function deliver (p, ip) {
    if (!guestMac || (ip[0] >> 4) !== 4) { stats.dropped++; return }
    const src = ((ip[12] << 24) | (ip[13] << 16) | (ip[14] << 8) | ip[15]) >>> 0
    if (p !== exitPeer && src !== ipnum(p.ip)) { stats.dropped++; return } // cryptokey routing: a mesh peer only sends from its address (the exit: any)
    const len = Math.min((ip[2] << 8) | ip[3], ip.length)
    const f = new Uint8Array(14 + len)
    f.set(guestMac, 0); f.set(GW_MAC, 6); f[12] = 0x08; f[13] = 0x00
    f.set(ip.subarray(0, len), 14)
    stats.rx++
    onFrame(f)
  }

  // ---- relay: hello, peer list, signaling ----
  const hello = await new Promise((resolve, reject) => {
    ws.onerror = () => reject(new Error(`mesh relay ${url}: connection failed`))
    ws.onclose = () => { clearInterval(timer); log(`mesh relay closed: ${JSON.stringify(stats)}`); if (!me) reject(new Error(`mesh relay ${url} closed`)) }
    ws.onopen = () => ws.send(JSON.stringify(exit ? { pub: myPub, exit } : { pub: myPub }))
    ws.onmessage = e => {
      if (typeof e.data !== 'string') { if (exitPeer) onDatagram(exitPeer, new Uint8Array(e.data)); return } // from wgr0
      const m = JSON.parse(e.data)
      if (m.mode === 'mesh') { me = m; resolve(m); return }
      if (m.type === 'peers') {
        const seen = new Set()
        for (const v of m.peers) {
          if (v.pub === myPub) continue
          seen.add(v.node)
          if (!peers.has(v.node)) addPeer(v)
        }
        for (const p of [...peers.values()]) if (!seen.has(p.node)) removePeer(p)
      } else if (m.type === 'signal') onSignal(m.from, m.data)
    }
  })
  guestIp = hello.ip.split('.').map(Number)
  if (exit && hello.exit !== exit) throw new Error(`mesh relay: no ${exit} exit in the hello (${JSON.stringify(hello)})`)
  if (hello.exit === 'wg') { // wgr0: the default peer, over the WebSocket
    u8().set(unhex(hello.server_pub), b.key)
    const tunnel = x.st_tunnel_new(s.iface, b.key, 0, 0, now(), b.err)
    if (!tunnel) throw new Error('sanstun: tunnel_new for wgr0 failed')
    exitPeer = { node: 'wgr0', pub: hello.server_pub, ip: 'the default route', tunnel, open: true, established: false, queue: [] }
    byTunnel.set(x.st_tunnel_id(tunnel), exitPeer)
    initiate(exitPeer)
  }
  timer = setInterval(() => {
    for (const p of exitPeer ? [...peers.values(), exitPeer] : peers.values()) { x.st_tunnel_handle_timeout(p.tunnel, now()); events(p) }
  }, 250)
  log(`mesh: node ${hello.node}, guest ${hello.ip} gw ${hello.gw}${exitPeer ? `, default route via wgr0 (${hello.server_pub.slice(0, 16)}...)` : ''}`)

  return {
    ip: hello.ip, gw: hello.gw, stats, peers,
    send (frame) {
      if (frame.length < 14) return
      if (!guestMac) guestMac = frame.slice(6, 12)
      const type = (frame[12] << 8) | frame[13]
      if (type === 0x0800) {
        const len = Math.min((frame[16] << 8) | frame[17], frame.length - 14)
        const dst = ((frame[30] << 24) | (frame[31] << 16) | (frame[32] << 8) | frame[33]) >>> 0
        let p = byIp.get(dst)
        if (!p || !p.open) p = exitPeer // not a peer, or no data channel (yet): the default route, if there is one
        if (!p) { stats.noroute++; return }
        if (p === exitPeer) stats.viaExit = (stats.viaExit ?? 0) + 1
        encrypt(p, frame.subarray(14, 14 + len))
      } else if (type === 0x0806 && frame.length >= 42 && frame[20] === 0 && frame[21] === 1) { // ARP request
        const tpa = frame.subarray(38, 42)
        if (guestIp.every((v, i) => v === tpa[i])) return
        const r = new Uint8Array(42)
        r.set(frame.subarray(6, 12), 0); r.set(GW_MAC, 6); r[12] = 0x08; r[13] = 0x06
        r.set([0, 1, 8, 0, 6, 4, 0, 2], 14)
        r.set(GW_MAC, 22); r.set(tpa, 28); r.set(frame.subarray(22, 28), 32); r.set(frame.subarray(28, 32), 38)
        stats.arp++
        queueMicrotask(() => onFrame(r))
      } else stats.dropped++
    },
    close () { clearInterval(timer); for (const p of [...peers.values()]) removePeer(p); if (exitPeer) x.st_tunnel_free(exitPeer.tunnel); ws.close() }
  }
}
