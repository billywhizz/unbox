// net-p2p.js: the network for machine.js: machines in browser tabs, peer to peer, WireGuard over WebRTC data channels,
// found through relay.js (signaling only). Default deny: a machine accepts a peer only if the allow-list says so or
// the user says yes when it knocks.
//
// Identities and addresses: identity.js. This machine is <id>.<n>, its guest 10.x.y.z/8 (derived from id and n),
// gateway 10.0.0.1 (made up: this page answers ARP for every address, so every packet for a peer reaches it).
//
// Knock (all messages go through the relay as {type:"send", to, data}):
//   A -> B  {t:"knock", to:B, wg, ts, sig}   sig by A's identity over "unbox-knock-1\n<A>\n<B>\n<wg>\n<ts>"
//   B -> A  {t:"accept", to:A, wg, ts, sig}  sig by B's identity over "unbox-accept-1\n<B>\n<A>\n<wg>\n<ts>"
//   then    {t:"signal", sdp | candidate}   WebRTC offer/answer/ICE (the smaller WireGuard key offers)
// wg: this page's WireGuard public key (hex; made by sanstun per page load, never stored). Each side checks the
// other's signature against the identity in its relay address, so the relay can't substitute keys: it can only drop
// messages. B allows A when A is B's own identity (another machine of this browser), the allow-list grants A this
// machine, or the user accepts (A then gets this machine);
// knocking on B puts B on A's allow-list for A's machine. Packets from a peer must come from its derived address.
//
//   const net = await connect({ relay, module, me, n, onFrame, log, ask, iceServers, exit, relayExit, exitMesh, policy })
//   net.ip, net.gw, net.addr, net.send(frame), net.knock(addr), net.knocked(), net.stats, net.peers, net.close()
//   knocked(): the addresses this page knocked on (not the exit), for knocking on them again after a resume
//   ask({ addr, id, n, ip }) -> Promise<'allow' | 'block' | 'ignore'>   (the page's prompt)
//   exit: an exit's address (exit.js): knocked on at start; every destination that isn't a connected peer goes to it
//         (except other machines, see exitMesh), and what it sends back may come from any address.
//   exitMesh: also send other machines' addresses (10.0.0.0/8) to the exit when there's no direct link to them (its
//         kernel routes them back out to that machine, if the exit has a link to it). Off: only a direct link reaches
//         another machine, so a broken one shows instead of quietly going through the exit.
//   iceServers: STUN servers; none: the relay's own, if it has one (it tells a page its public address).
//   relayExit: use the exit the relay announces (relay.js --exit), if no exit was given.
//   policy: { allows(id, n), allow(id, n), block(id), isBlocked(id) }, the allow-list (default: identity.js's, in
//         IndexedDB; exit.js passes its own).
import { sanstun } from './sanstun.js'
import { GATEWAY, parseAddr, addressOf, verify, signText, allows, allow, block, isBlocked } from './identity.js'
const browserPolicy = { allows, allow, block, isBlocked }

const GW_MAC = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01]
const QUEUE_MAX = 64
const KNOCK_MAX_AGE = 5 * 60 * 1000
const RETRY = 5000
const hex = b => Array.from(b, v => v.toString(16).padStart(2, '0')).join('')
const unhex = s => Uint8Array.from(s.match(/../g), h => parseInt(h, 16))
const ipnum = s => s.split('.').reduce((a, v) => (a << 8) | Number(v), 0) >>> 0

export async function connect ({ relay, module, me, n, onFrame, log = () => {}, ask, iceServers = [], exit = null, relayExit = false, exitMesh = false, policy = browserPolicy }) {
  const s = sanstun(module, log)
  const { x, b, u8, now, u32, out } = s
  const myWg = hex(s.pub)
  const addr = `${me.id}.${n}`
  const ip = await addressOf(me.id, n)
  const guestIp = ip.split('.').map(Number)
  const stats = { tx: 0, rx: 0, arp: 0, dropped: 0, noroute: 0, queued: 0, handshakes: 0, errors: 0, knocks: 0 }
  const peers = new Map()    // addr -> peer
  const byTunnel = new Map() // sanstun tunnel id -> peer
  const byIp = new Map()     // u32 address -> peer
  const wanted = new Set()   // addresses we knock on (and again after a failure)
  const asking = new Set()   // addresses whose knock is being looked at (a prompt may be open)
  const unrouted = new Set() // machine addresses already logged as not sent to the exit (exitMesh off), to log each once
  let ws = null, ready = false, closed = false, hinted = false
  let ice = iceServers // given ones, else the relay's own STUN server (its welcome says if it has one)
  // The guest's MAC is ours to give (machine.js wasm_driver_net_init: 02:00 + its IPv4 address), so packets for it can
  // be delivered before it has sent anything (a freshly booted guest is silent until something wakes it).
  const guestMac = Uint8Array.from([0x02, 0x00, ...guestIp])

  // ---- relay ----
  const send = (to, data) => { if (ready && ws.readyState === 1) ws.send(JSON.stringify({ type: 'send', to, data })) }
  function openRelay () {
    return new Promise((resolve, reject) => {
      ready = false
      try { ws = new WebSocket(relay) } catch (e) { log(`relay ${relay}: ${e.message}`); reject(e); return } // a bad URL: no retry
      // Lost, once per socket: browsers fire error then close, Node 22's WebSocket only error for a refused
      // connection (and leaves it CONNECTING), so either event ends this socket and schedules the next attempt.
      const socket = ws
      let ended = false
      const lost = e => {
        if (ended) return
        ended = true
        const was = ready
        if (ws === socket) ready = false
        reject(new Error(`relay ${relay}: ${e ? `closed (${e.code} ${e.reason})` : 'connection failed'}`))
        if (socket.readyState !== WebSocket.CLOSED) socket.close()
        if (!closed) {
          log(was ? `relay closed${e ? ` (${e.code}${e.reason ? ` ${e.reason}` : ''})` : ''}; reconnecting in ${RETRY / 1000} s`
            : `relay ${relay} unreachable; trying again in ${RETRY / 1000} s${hinted ? '' : ' (is it running? If the browser asked about access to your local network, allow it)'}`)
          hinted = true
          setTimeout(reconnect, RETRY)
        }
      }
      ws.onerror = () => lost(null)
      ws.onclose = e => lost(e)
      ws.onmessage = async e => {
        const m = JSON.parse(e.data)
        if (m.type === 'challenge') {
          const sig = await signText(me, `unbox-relay-1\n${new URL(relay).host}\n${m.nonce}`)
          ws.send(JSON.stringify({ type: 'hello', id: me.id, machine: n, sig }))
        } else if (m.type === 'welcome') {
          ready = true
          const host = new URL(relay).hostname
          if (!iceServers.length) ice = Number.isInteger(m.stun) && !/^(localhost|127\..*)$/.test(host) ? [{ urls: `stun:${host}:${m.stun}` }] : []
          log(`relay ${relay}: connected${m.exit ? `, it has an exit (${short(m.exit)})` : ''}`)
          resolve()
          useRelayExit(m.exit, false) // knocked on by the loop below
          for (const a of wanted) if (!peers.has(a)) knock(a)
        } else if (m.type === 'exit') useRelayExit(m.exit, true)
        else if (m.type === 'message') onMessage(m.from, m.data)
        else if (m.type === 'error' && m.error === 'offline') {
          if (wanted.has(m.to) && !peers.has(m.to)) { log(`${short(m.to)} is offline; trying again in ${RETRY / 1000} s`); retry(m.to) }
        } else if (m.type === 'error') log(`relay: ${m.error}`)
      }
    })
  }
  // a failed or lost connection is retried by onclose (the rejection itself needs no handling)
  const reconnect = () => { if (!closed) openRelay().catch(() => {}) }
  // the relay's exit, if we take it: once, and never in place of one we were given
  function useRelayExit (a, now) {
    if (!relayExit || exit || !parseAddr(a) || a === addr) return
    exit = a
    log(`exit: the relay's, ${short(exit)} (every non-peer destination)`)
    if (now) knock(exit); else wanted.add(exit)
  }
  const retryTimers = new Map()
  function retry (a) {
    if (retryTimers.has(a)) return
    retryTimers.set(a, setTimeout(() => { retryTimers.delete(a); if (wanted.has(a) && !peers.has(a)) knock(a) }, RETRY))
  }

  // ---- knocks ----
  async function knock (to) {
    const t = parseAddr(to)
    if (!t) { log(`not a machine address: ${to}`); return }
    if (to === addr) { log('that is this machine'); return }
    wanted.add(to)
    await policy.allow(t.id, n) // they may connect back to this machine
    if (!ready) { log(`will knock on ${short(to)} once the relay is up`); return } // the welcome sends every wanted knock
    const ts = Date.now()
    send(to, { t: 'knock', to, wg: myWg, ts, sig: await signText(me, `unbox-knock-1\n${addr}\n${to}\n${myWg}\n${ts}`) })
    log(`knocking on ${short(to)}`)
  }
  // WebRTC messages can arrive while we still check the `accept` (or make the peer) they belong to: kept until that is done.
  const held = new Map() // addr -> { users, messages }
  async function holding (from, work) {
    const h = held.get(from) ?? { users: 0, messages: [] }
    held.set(from, h)
    h.users++
    try { await work() } finally {
      if (--h.users === 0) {
        held.delete(from)
        for (const d of h.messages) await onSignal(peers.get(from), d)
      }
    }
  }
  async function onMessage (from, d) {
    const f = parseAddr(from)
    if (!f || !d || typeof d !== 'object') return
    if (d.t === 'knock') {
      if (d.to !== addr || !/^[0-9a-f]{64}$/.test(d.wg) || !(Math.abs(Date.now() - d.ts) < KNOCK_MAX_AGE)) return
      if (!await verify(f.id, `unbox-knock-1\n${from}\n${addr}\n${d.wg}\n${d.ts}`, d.sig)) { log(`bad knock signature from ${short(from)}`); return }
      if (asking.has(from)) return
      asking.add(from) // until the answer is stored: of two knocks in a row only one may ask
      try {
        if (await policy.isBlocked(f.id)) return
        stats.knocks++
        if (f.id !== me.id && !await policy.allows(f.id, n)) { // our own identity's machines are always allowed
          const answer = await ask({ addr: from, id: f.id, n: f.n, ip: await addressOf(f.id, f.n) })
          if (answer === 'block') { await policy.block(f.id); log(`blocked ${short(from)}`); return }
          if (answer !== 'allow') return
          await policy.allow(f.id, n)
        }
      } finally { asking.delete(from) }
      const ts = Date.now()
      const sig = await signText(me, `unbox-accept-1\n${addr}\n${from}\n${myWg}\n${ts}`)
      await holding(from, async () => {
        send(from, { t: 'accept', to: from, wg: myWg, ts, sig })
        await addPeer(from, f, d.wg)
      })
    } else if (d.t === 'accept') {
      if (d.to !== addr || !wanted.has(from) || !/^[0-9a-f]{64}$/.test(d.wg) || !(Math.abs(Date.now() - d.ts) < KNOCK_MAX_AGE)) return
      await holding(from, async () => {
        if (!await verify(f.id, `unbox-accept-1\n${from}\n${addr}\n${d.wg}\n${d.ts}`, d.sig)) { log(`bad accept signature from ${short(from)}`); return }
        await addPeer(from, f, d.wg)
      })
    } else if (d.t === 'signal') {
      const h = held.get(from)
      if (!h) onSignal(peers.get(from), d)
      else if (h.messages.length < 100) h.messages.push(d)
    }
  }

  // ---- per peer: tunnel + WebRTC ----
  // what a candidate address is, for the log
  const kind = c => {
    const m = /^(?:candidate:)?\S+ \d+ (\w+) \d+ (\S+) \d+ typ (\w+)/.exec(c.candidate ?? '')
    return !m ? 'unknown' : m[3] === 'host' ? (m[2].endsWith('.local') ? 'local (hidden name)' : 'local') : m[3] === 'srflx' ? 'public (STUN)' : m[3]
  }
  const adding = new Map() // addr -> wg key of an addPeer still in progress
  async function addPeer (a, { id, n: pn }, wg) {
    // both sides knocked, or a knock came twice: set up once per session (calls can overlap across the await below)
    if (peers.get(a)?.wg === wg || adding.get(a) === wg) return
    adding.set(a, wg)
    const pip = await addressOf(id, pn)
    if (adding.get(a) !== wg) return // a newer session for this peer started meanwhile
    adding.delete(a)
    const old = peers.get(a)
    const other = byIp.get(ipnum(pip))
    if (other && other.addr !== a) { log(`${short(a)}: address ${pip} collides with ${short(other.addr)}; refused`); return }
    if (old) removePeer(old, 'new session')
    u8().set(unhex(wg), b.key)
    const tunnel = x.st_tunnel_new(s.iface, b.key, 0, 0, now(), b.err)
    if (!tunnel) { log(`sanstun: tunnel_new for ${short(a)} failed`); return }
    const p = { addr: a, ip: pip, wg, tunnel, pc: null, dc: null, open: false, established: false, queue: [], pending: [], offerer: myWg < wg, ours: new Set(), theirs: new Set() }
    peers.set(a, p)
    byTunnel.set(x.st_tunnel_id(tunnel), p)
    byIp.set(ipnum(pip), p)
    p.pc = new RTCPeerConnection({ iceServers: ice })
    p.pc.onicecandidate = e => { if (e.candidate) { const c = e.candidate.toJSON(); p.ours.add(kind(c)); send(a, { t: 'signal', candidate: c }) } }
    p.pc.onconnectionstatechange = () => {
      const st = p.pc.connectionState
      const kinds = s => [...s].join(', ') || 'none'
      log(`${short(a)} (${pip}): ${st}${st === 'failed' ? ` (no direct path between the two networks; addresses tried, ours: ${kinds(p.ours)}; theirs: ${kinds(p.theirs)})` : ''}`)
      if ((st === 'failed' || st === 'closed') && peers.get(a) === p) {
        removePeer(p, st)
        if (wanted.has(a)) retry(a)
      }
    }
    if (p.offerer) {
      useChannel(p, p.pc.createDataChannel('wg', { ordered: false, maxRetransmits: 0 }))
      p.pc.createOffer().then(o => p.pc.setLocalDescription(o)).then(() => send(a, { t: 'signal', sdp: p.pc.localDescription.toJSON() }))
        .catch(e => log(`offer to ${short(a)}: ${e}`))
    } else p.pc.ondatachannel = e => useChannel(p, e.channel)
    log(`peer ${short(a)} at ${pip}`)
  }
  function useChannel (p, dc) {
    p.dc = dc
    dc.binaryType = 'arraybuffer'
    dc.onopen = () => { p.open = true; if (p.offerer) initiate(p) }
    // The other side closed its connection (its tab suspended, reloaded or closed): gone now, not when ICE gives up on
    // it ('failed', ~30 s later), so a peer we knocked on is knocked on again after RETRY.
    dc.onclose = () => {
      p.open = false; p.established = false
      if (peers.get(p.addr) !== p) return
      removePeer(p, 'channel closed')
      if (wanted.has(p.addr)) retry(p.addr)
    }
    dc.onmessage = e => onDatagram(p, new Uint8Array(e.data))
  }
  function removePeer (p, why) {
    if (peers.get(p.addr) !== p) return
    peers.delete(p.addr); byIp.delete(ipnum(p.ip))
    for (const [k, q] of byTunnel) if (q === p) byTunnel.delete(k)
    p.pc.close()
    x.st_tunnel_free(p.tunnel)
    log(`${short(p.addr)} gone (${why})`)
  }
  async function onSignal (p, d) {
    if (!p) return
    try {
      if (d.sdp) {
        await p.pc.setRemoteDescription(d.sdp)
        for (const c of p.pending.splice(0)) await p.pc.addIceCandidate(c)
        if (d.sdp.type === 'offer') {
          await p.pc.setLocalDescription(await p.pc.createAnswer())
          send(p.addr, { t: 'signal', sdp: p.pc.localDescription.toJSON() })
        }
      } else if (d.candidate) {
        p.theirs.add(kind(d.candidate))
        if (p.pc.remoteDescription) await p.pc.addIceCandidate(d.candidate)
        else p.pending.push(d.candidate)
      }
    } catch (e) { log(`signaling with ${short(p.addr)}: ${e}`) }
  }

  // ---- WireGuard on the data channels ----
  const dcSend = (p, bytes) => { if (p.open && p.dc.bufferedAmount < 1 << 20) p.dc.send(bytes); else stats.dropped++ }
  function initiate (p, restart = false) { if (x.st_tunnel_initiate(p.tunnel, restart ? 1 : 0, now(), b.out, b.out_len) === 1) dcSend(p, out()) }
  function events (p) {
    for (;;) {
      const ev = x.st_tunnel_poll_event(p.tunnel, b.out, b.out_len, b.times)
      if (ev === 0) return
      if (ev === 1 || ev === 2) dcSend(p, out())
      else if (ev === 3) {
        if (!p.established) { stats.handshakes++; log(`WireGuard session with ${short(p.addr)} (${p.ip}) established`) }
        p.established = true
        while (p.queue.length) encrypt(p, p.queue.shift())
      } else if (ev === 4) { p.established = false; initiate(p, true) }
    }
  }
  function encrypt (p, pkt) {
    u8().set(pkt, b.pt)
    const rc = x.st_tunnel_encapsulate(p.tunnel, b.pt, pkt.length, b.wire, 2048, now(), b.wire_len)
    if (rc === 0) { dcSend(p, u8().subarray(b.wire, b.wire + u32(b.wire_len))); stats.tx++; return }
    if (rc === -11) { // no session yet
      if (p.queue.length < QUEUE_MAX) { p.queue.push(pkt.slice()); stats.queued++ } else stats.dropped++
      if (p.open) initiate(p)
      return
    }
    stats.errors++
  }
  function onDatagram (p, d) {
    u8().set(d, b.dgram)
    const kind = x.st_interface_receive(s.iface, b.src, 51820, 0, b.dgram, d.length, now(), b.msg, b.tid, b.peer_pub, b.out, b.out_len)
    if (kind === 5) { dcSend(p, out()); return }
    // a handshake initiation names its sender's key, everything else the tunnel: either must be this channel's peer
    const ok = kind === 1 ? hex(u8().subarray(b.peer_pub, b.peer_pub + 32)) === p.wg : byTunnel.get(u32(b.tid)) === p
    if (!ok) { stats.errors++; return }
    if (kind === 1 || kind === 2) { if (x.st_tunnel_handle(p.tunnel, b.msg, now(), b.out, b.out_len) === 1) dcSend(p, out()) }
    else if (kind === 3) x.st_tunnel_handle(p.tunnel, b.msg, now(), b.out, b.out_len)
    else if (kind === 4) {
      const rc = x.st_tunnel_decapsulate(p.tunnel, b.msg, b.dgram, d.length, b.plain, 65536, now(), b.plain_len)
      if (rc === 0) deliver(p, u8().slice(b.plain, b.plain + u32(b.plain_len)))
      else if (rc !== 1) stats.errors++
    } else stats.errors++
    events(p)
  }
  function deliver (p, pkt) {
    if ((pkt[0] >> 4) !== 4) { stats.dropped++; return }
    const src = ((pkt[12] << 24) | (pkt[13] << 16) | (pkt[14] << 8) | pkt[15]) >>> 0
    if (src !== ipnum(p.ip) && p.addr !== exit) { stats.dropped++; return } // a peer only sends from its own address (an exit: any)
    const len = Math.min((pkt[2] << 8) | pkt[3], pkt.length) // sanstun pads the plaintext
    const f = new Uint8Array(14 + len)
    f.set(guestMac, 0); f.set(GW_MAC, 6); f[12] = 0x08; f[13] = 0x00
    f.set(pkt.subarray(0, len), 14)
    stats.rx++
    onFrame(f)
  }

  const timer = setInterval(() => { for (const p of peers.values()) { x.st_tunnel_handle_timeout(p.tunnel, now()); events(p) } }, 250)
  // The relay connects in the background: the guest's address is derived locally, so the machine boots without
  // waiting for it; knocks made before it is up (?peer=) are sent when it welcomes us.
  reconnect()
  log(`machine ${short(addr)}: guest ${ip}/8, gateway ${GATEWAY}`)
  if (exit) { log(`exit: ${short(exit)} (every non-peer destination)`); knock(exit) }

  return {
    ip, gw: GATEWAY, addr, stats, peers,
    knock,
    knocked: () => [...wanted].filter(a => a !== exit),
    send (frame) {
      if (frame.length < 14) return
      const type = (frame[12] << 8) | frame[13]
      if (type === 0x0800 && frame.length >= 34) {
        const len = Math.min((frame[16] << 8) | frame[17], frame.length - 14)
        const dst = ((frame[30] << 24) | (frame[31] << 16) | (frame[32] << 8) | frame[33]) >>> 0
        let p = byIp.get(dst)
        // not a connected peer: the exit, if there is one (another machine's address only with exitMesh)
        if (!p?.open && exit && (exitMesh || (dst >>> 24) !== 10)) p = peers.get(exit)
        if (!p?.open) {
          stats.noroute++
          if (exit && !exitMesh && (dst >>> 24) === 10 && !unrouted.has(dst) && unrouted.size < 64) {
            unrouted.add(dst)
            log(`no direct link to ${[dst >>> 24, (dst >> 16) & 255, (dst >> 8) & 255, dst & 255].join('.')}: not sent through the exit (exitMesh off)`)
          }
          return
        }
        encrypt(p, frame.subarray(14, 14 + len))
      } else if (type === 0x0806 && frame.length >= 42 && frame[20] === 0 && frame[21] === 1) { // ARP request
        const tpa = frame.subarray(38, 42)
        if (guestIp.every((v, i) => v === tpa[i])) return // the guest probing its own address
        const r = new Uint8Array(42)
        r.set(frame.subarray(6, 12), 0); r.set(GW_MAC, 6); r[12] = 0x08; r[13] = 0x06
        r.set([0, 1, 8, 0, 6, 4, 0, 2], 14)
        r.set(GW_MAC, 22); r.set(tpa, 28); r.set(frame.subarray(22, 28), 32); r.set(frame.subarray(28, 32), 38)
        stats.arp++
        queueMicrotask(() => onFrame(r))
      } else stats.dropped++
    },
    close () {
      closed = true
      clearInterval(timer)
      for (const t of retryTimers.values()) clearTimeout(t)
      for (const p of [...peers.values()]) removePeer(p, 'closed')
      ws?.close()
    }
  }
}

const short = a => `${a.slice(0, 8)}..${a.slice(a.lastIndexOf('.'))}`
