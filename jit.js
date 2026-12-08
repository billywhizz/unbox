// The host side of kwemu's JIT: hot guest (aarch64) code compiled to WebAssembly.
// Ported from unkernel's js/core/jit.ts (MIT, Copyright (C) 2026 Pooya Parsa; .licenses/unkernel-MIT.txt).
//
// kwemu, the CPU emulator inside the kernel, translates code that runs often into small wasm modules (a few KiB) in
// guest memory. The host compiles each one synchronously and puts its function in a slot of the kernel's own function
// table (a pool of 1024 stubs, so the table never grows); when kwemu frees the slot, the stub goes back. A compile that
// fails returns -1 (kwemu interprets that block for good) and never throws into the kernel.
//
// Freed is not collected: the browser sees little of what a module costs, so it starts no garbage collection for them.
// From NUDGE freed but uncollected modules on, every compile allocates (and detaches at once) a large ArrayBuffer, which
// counts towards the next collection; its size doubles while that leads to none. At LIMIT compiles are refused.
const NUDGE = 256, LIMIT = 2048, NUDGE_MAX = 2 ** 32, NUDGE_PATIENCE_MS = 250
const MAX_MODULE = 1 << 20
// microseconds of compiling per KiB of module: kwemu doubles its threshold while compiles are slow
const SLOW_US = 68, NORMAL_US = 54, COST_MIN = 64

// What the engine compiles, asked with small probe modules.
const wasm = (...b) => new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, ...b])
const SIMD = wasm(1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11) // i8x16.popcnt
const TAIL = wasm(1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 10, 6, 1, 4, 0, 18, 0, 11) // return_call
const WIDE = wasm(1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 10, 20, 1, 18, 0, // i64.mul_wide_s, i64.mul_wide_u
  66, 0, 66, 0, 0xfc, 0x15, 26, 26, 66, 0, 66, 0, 0xfc, 0x16, 26, 26, 11)
// Are relaxed multiply-adds fused here? x * x - y, with operands whose fused result is not 0 (f64x2 and f32x4).
function fusedMadd () {
  const body = (t, op) => {
    const splat = t === 0x7c ? 0x14 : 0x13, lane = t === 0x7c ? 0x21 : 0x1f
    const b = [0, 0x20, 0, 0xfd, splat, 0x20, 1, 0xfd, splat, 0x20, 2, 0xfd, splat, 0xfd, op, 2, 0xfd, lane, 0, 0x0b]
    return [b.length, ...b]
  }
  try {
    const { a, b, c, d } = new WebAssembly.Instance(new WebAssembly.Module(wasm(
      1, 15, 2, 0x60, 3, 0x7c, 0x7c, 0x7c, 1, 0x7c, 0x60, 3, 0x7d, 0x7d, 0x7d, 1, 0x7d,
      3, 5, 4, 0, 0, 1, 1, 7, 17, 4, 1, 97, 0, 0, 1, 98, 0, 1, 1, 99, 0, 2, 1, 100, 0, 3,
      10, 85, 4, ...body(0x7c, 0x87), ...body(0x7c, 0x88), ...body(0x7d, 0x85), ...body(0x7d, 0x86)))).exports
    const x = 1 + 2 ** -27, y = 1 + 2 ** -26, fx = 1 + 2 ** -12, fy = 1 + 2 ** -11
    return a(x, x, -y) === 2 ** -54 && b(x, x, y) === -(2 ** -54) && c(fx, fx, -fy) === 2 ** -24 && d(fx, fx, fy) === -(2 ** -24)
  } catch { return false }
}

// { imports, attach (exports), stats, summary () }: imports go into the kernel's `unkernel` imports, attach() is called
// with the instance's exports before _start or kw_resume.
export function createJit ({ memory, memory64 = false, shared = false, log = () => {} }) {
  const stats = { caps: 0, compiled: 0, live: 0, maxLive: 0, freed: 0, collected: 0, retained: 0, maxRetained: 0, nudges: 0, refused: 0, failed: 0, bytes: 0, ms: 0, maxMs: 0 }
  const stubs = new Map() // slot -> kwemu's stub
  const registry = new FinalizationRegistry(() => { stats.collected++; stats.retained = Math.max(0, stats.freed - stats.collected) })
  let table = null, big = false, slow = false, warnings = 0
  let nudgeBytes = 64 << 20, nudgeAt = 0, nudgeCollected = 0
  const index = slot => big ? BigInt(slot) : slot // table64 (the wasm64 kernel)

  const failed = what => { stats.failed++; if (warnings++ < 5) log(`jit: ${what}`); return -1 }
  const freed = () => { stats.freed++; stats.retained = stats.freed - stats.collected; stats.maxRetained = Math.max(stats.maxRetained, stats.retained) }

  function nudge () {
    const now = performance.now()
    if (stats.collected !== nudgeCollected) { nudgeCollected = stats.collected; nudgeAt = now }
    else if (now - nudgeAt >= NUDGE_PATIENCE_MS) {
      if (nudgeAt > 0 && nudgeBytes < NUDGE_MAX) nudgeBytes *= 2
      nudgeAt = now
    }
    try { new ArrayBuffer(nudgeBytes).transfer(0); stats.nudges++ } catch { if (nudgeBytes > 1 << 20) nudgeBytes /= 2 }
  }

  const imports = {
    // asked once per boot or resume, after attach()
    kw_host_jit_caps () {
      if (!table) return 0
      const simd = WebAssembly.validate(SIMD), tail = WebAssembly.validate(TAIL)
      stats.caps = 1 | (memory64 ? 0 : 2) | (shared ? 8 : 0) | 16 | // available, 32-bit memory, shared memory, env.table
        (simd ? 32 : 0) | (simd && fusedMadd() ? 64 : 0) | (tail ? 128 | 512 : 0) | // SIMD, fused madd, tail calls + chaining
        (WebAssembly.validate(WIDE) ? 1024 : 0) // wide multiply
      log(`jit: on (caps 0x${stats.caps.toString(16)})`)
      return stats.caps
    },
    // 0 compiled; 1 and 2 too, and compiles are normal or slow in this browser; -1 not compiled
    kw_host_jit_compile (ptr, len, slot, flags) {
      if (stats.retained >= NUDGE) nudge()
      if (stats.retained >= LIMIT) { if (stats.refused++ === 0) log(`jit: ${stats.retained} freed modules not collected yet: refusing compiles until they are`); return -1 }
      const t0 = performance.now(), p = Number(ptr), n = Number(len)
      if (!table || !(slot > 0 && slot < Number(table.length))) return failed(`bad slot ${slot}`)
      if (!(n > 0 && n <= MAX_MODULE && p >= 0 && p + n <= memory.buffer.byteLength)) return failed(`bad module ${p}+${n}`)
      try {
        const bytes = new Uint8Array(memory.buffer, p, n)
        const module = new WebAssembly.Module(shared ? bytes.slice() : bytes)
        const { f } = new WebAssembly.Instance(module, { env: { memory, table } }).exports
        if (flags & 1) f(0n, 0n, 0n, 0n) // returns at once, after the engine compiled it
        const stub = table.get(index(slot))
        table.set(index(slot), f)
        registry.register(module, 0)
        if (stubs.has(slot)) freed() // replaced without a free: the original stub stays saved
        else stubs.set(slot, stub)
      } catch (e) { return failed(`compile into slot ${slot}: ${e?.message ?? e}`) }
      const ms = performance.now() - t0
      stats.compiled++
      stats.bytes += n
      stats.ms += ms
      stats.maxMs = Math.max(stats.maxMs, ms)
      stats.live = stubs.size
      stats.maxLive = Math.max(stats.maxLive, stats.live)
      if (stats.compiled < COST_MIN) return 0
      slow = stats.ms * 1000 / (stats.bytes / 1024) >= (slow ? NORMAL_US : SLOW_US)
      return slow ? 2 : 1
    },
    kw_host_jit_free (slot) {
      if (!stubs.has(slot)) { failed(`free of slot ${slot}, which holds no compiled block`); return }
      table.set(index(slot), stubs.get(slot))
      stubs.delete(slot)
      stats.live = stubs.size
      freed()
    }
  }
  return {
    imports,
    stats,
    attach (exports) { table = exports.__indirect_function_table ?? null; big = typeof table?.length === 'bigint' },
    summary: () => `jit: ${stats.compiled} compiled (${(stats.bytes / 1024).toFixed(0)} KiB in ${stats.ms.toFixed(0)} ms, longest ${stats.maxMs.toFixed(1)} ms), at most ${stats.maxLive} live, ${stats.freed} freed, ${stats.collected} collected, ${stats.nudges} GC nudges, ${stats.refused} refused, ${stats.failed} failed`
  }
}
