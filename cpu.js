// cpu.js: an extra CPU of a machine (an SMP kernel, kernel-smp.wasm): another instance of the kernel's module on the same
// shared memory, in a worker of its own (cpu-worker.js), started by CPU 0's host (kernel.js).
//
// CPU 0 keeps every device. This side serves only what any CPU needs: switching tasks (a JSPI stack belongs to the
// thread that made it; a task the kernel moves starts on a fresh stack on its new CPU, and wasm_stack_drop tells the old
// one), clocks, random numbers, console output and the JIT (its own table, its own compiled code). An idle CPU blocks
// its thread inside the kernel (memory.atomic.wait32 on its word of pending interrupts), so nothing here waits for that.
// Follows unkernel's js/core/cpu.ts (MIT, Copyright (C) 2026 Pooya Parsa; .licenses/unkernel-MIT.txt).
//
// runCpu(port): the first message is { cpu, cpus, idle, resume, module, memory, memory64, initFlag, irqWord0, epoch, jit,
// con, page }; con and page: console.js. To CPU 0's host: { t: 'log', text }, { t: 'exit', code }, { t: 'trap', text }.
import { createJit } from './jit.js'
import { consoleWriter } from './console.js'

const IPI_STOP = 1 << 26 // KW_IPI_STOP (the kernel's asm/irq.h)
const SUCCESS = 0, BADF = 8, INVAL = 28, ENOSYS = 38

export function runCpu (port) {
  port.onmessage = e => { port.onmessage = null; run(port, e.data).catch(() => {}) } // every failure has been reported
}

async function run (port, { cpu, cpus, idle, resume, module, memory, memory64, initFlag, irqWord0, epoch, jit: useJit, con, page }) {
  const u8 = new Uint8Array(memory.buffer), dv = new DataView(memory.buffer), i32 = new Int32Array(memory.buffer)
  let exited = false
  // The session ends here: CPU 0 may be spinning for this CPU, and would never get to the message without the stop IPI.
  function end (message) {
    if (exited) return
    exited = true
    port.postMessage(message)
    Atomics.or(i32, irqWord0 >> 2, IPI_STOP)
    Atomics.notify(i32, irqWord0 >> 2)
  }
  const STACK_DROPPED = Symbol('stack dropped')
  const trap = e => { if (e !== STACK_DROPPED) end({ t: 'trap', text: `CPU ${cpu}: ${e?.stack ?? e}` }) }
  try {
    if (typeof WebAssembly.Suspending !== 'function') throw new Error('no JSPI in this worker')
    // an instance initialises the memory unless this reads 2 (CPU 0's did)
    if (!initFlag || Atomics.load(i32, initFlag >> 2) !== 2) throw new Error('the kernel image is not initialised')

    const out = consoleWriter(con, (m, transfer) => page.postMessage(m, transfer))
    const never = () => new Promise(() => {})
    const dropThenable = { then (_, reject) { reject(STACK_DROPPED) } }
    const resumers = new Map() // task -> resolve() of its parked stack
    const dropStack = task => { const r = resumers.get(task); if (r) { resumers.delete(task); r(dropThenable) } }
    let retFromFork = null
    const yields = new MessageChannel(), yielding = []
    yields.port1.onmessage = () => yielding.shift()()

    const wasi = {
      clock_time_get (id, _precision, time) {
        time >>>= 0
        if (id > 3) return INVAL
        if (id === 0) { dv.setBigUint64(time, BigInt(Date.now()) * 1000000n, true); return SUCCESS }
        const ns = Math.round((performance.timeOrigin + performance.now() - epoch) * 1e6) // CPU 0's clock
        dv.setUint32(time, ns >>> 0, true); dv.setUint32(time + 4, Math.floor(ns / 4294967296), true)
        return SUCCESS
      },
      random_get (buf, len) { buf >>>= 0; for (let off = 0; off < len; off += 65536) u8.set(crypto.getRandomValues(new Uint8Array(Math.min(len - off, 65536))), buf + off); return SUCCESS },
      fd_write (fd, iovs, n, nwritten) {
        if (fd !== 1 && fd !== 2) return BADF
        iovs >>>= 0
        let total = 0
        for (let i = 0; i < n; i++) {
          const p = dv.getUint32(iovs + 8 * i, true), len = dv.getUint32(iovs + 8 * i + 4, true)
          if (!len) continue
          const bytes = u8.slice(p, p + len)
          if (fd === 1) out.write(bytes)
          else port.postMessage({ t: 'stderr', text: new TextDecoder().decode(bytes) })
          total += len
        }
        dv.setUint32(nwritten >>> 0, total, true)
        return SUCCESS
      },
      // Every ~20 ms of busy user code: the engine's housekeeping (it counts the JIT's collected modules in tasks, and
      // an idle CPU never gets to its event loop), and the terminal if it is behind. Not for long: while this CPU is
      // here it answers no other CPU.
      sched_yield: new WebAssembly.Suspending(async () => {
        if (exited) return never()
        await new Promise(r => { yielding.push(r); yields.port2.postMessage(0) })
        await out.drained(1000)
        return exited ? never() : SUCCESS
      }),
      proc_exit: new WebAssembly.Suspending(code => { end({ t: 'exit', code }); return never() })
    }
    const jit = useJit ? createJit({ memory, memory64, shared: true, log: text => port.postMessage({ t: 'log', text: `CPU ${cpu}: ${text}` }) }) : null
    const unkernel = {
      wasm_init_flag: () => BigInt(initFlag),
      wasm_cpu_count: () => cpus,
      wasm_cpu_start: () => -ENOSYS, // only CPU 0 starts CPUs
      wasm_stack_drop: dropStack,
      wasm_dump_stacktrace (buf) { u8[Number(buf)] = 0 },
      wasm_switch_to: new WebAssembly.Suspending((prev, next, isNew, prevDead) => {
        if (exited) return never()
        const parked = prevDead ? new Promise(resolve => resolve(dropThenable)) : new Promise(resolve => resumers.set(prev, resolve))
        if (isNew) {
          dropStack(next)
          queueMicrotask(() => retFromFork(prev, next).then(() => trap(new Error('a task returned from ret_from_fork')), trap))
        } else {
          const resumeNext = resumers.get(next)
          if (!resumeNext) { trap(new Error(`switch to unknown task 0x${next.toString(16)}`)); return never() }
          resumers.delete(next)
          resumeNext(prev)
        }
        return parked
      }),
      ...jit?.imports ?? { kw_host_jit_caps: () => 0 }
    }
    // Any other import is a device's, which only CPU 0 has: a kernel bug if this CPU calls one.
    const imports = { env: { memory }, unkernel, wasi_snapshot_preview1: wasi }
    for (const { module: mod, name, kind } of WebAssembly.Module.imports(module)) {
      if (kind === 'function') imports[mod][name] ??= () => { throw new Error(`${name} called on CPU ${cpu}`) }
    }
    const { exports } = await WebAssembly.instantiate(module, imports)
    jit?.attach(exports)
    retFromFork = WebAssembly.promising(exports.ret_from_fork)
    WebAssembly.promising(resume ? exports.kw_secondary_resume : exports.kw_secondary_entry)(idle)
      .then(() => trap(new Error('the CPU\'s entry returned')), trap)
  } catch (e) { trap(e) }
}
