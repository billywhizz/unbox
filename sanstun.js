// sanstun.js: sanstun (userspace WireGuard, Rust, Apache-2.0) built for wasm32-wasip1 (repos/lo/lib/sanstun/capi), one
// instance per page. Our buffers live in 4 pages added to its memory. Used by net-p2p.js.
//
//   const s = sanstun(module, log)   s.x (exports), s.b (buffer addresses), s.u8(), s.u32(addr), s.out(), s.now(),
//                                    s.iface (the WireGuard interface), s.pub (its public key, 32 bytes)
const dec = new TextDecoder()

export function sanstun (module, log) {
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
