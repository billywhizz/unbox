// console.js: the guest's console output, from its CPUs' workers to the page's terminal.
//
// Every CPU posts its output straight to the page (CPU 0's host is often busy, and couldn't pass it on). The kernel writes
// to its console under a lock, so a number taken at each write gives the order; the page puts the pieces in it.
// More than UNSHOWN_MAX bytes not drawn yet: the CPUs wait when they yield, so `yes` can't fill the page's memory.
//
// con is an Int32Array, on a SharedArrayBuffer if there are several CPUs: [0] the next number, [1] bytes posted and not
// drawn. With one CPU the page can't reach it, and says what it has drawn in messages instead (kernel.js `shown`).
const SEQ = 0, UNSHOWN = 1
const UNSHOWN_MAX = 256 * 1024

export const consoleState = shared => new Int32Array(shared ? new SharedArrayBuffer(8) : new ArrayBuffer(8))
export const shown = (con, n) => { Atomics.sub(con, UNSHOWN, n); Atomics.notify(con, UNSHOWN) }

// A CPU's end. post(message, transfer) reaches the page.
export function consoleWriter (con, post) {
  return {
    write (bytes) {
      Atomics.add(con, UNSHOWN, bytes.length)
      post({ t: 'out', seq: Atomics.add(con, SEQ, 1), bytes }, [bytes.buffer])
    },
    // Resolves when the terminal has caught up, after ms at the latest.
    async drained (ms = Infinity) {
      const end = performance.now() + ms
      for (;;) {
        const n = Atomics.load(con, UNSHOWN), left = end - performance.now()
        if (n <= UNSHOWN_MAX || left <= 0) return
        if (con.buffer instanceof ArrayBuffer) await new Promise(r => setTimeout(r, 4)) // `shown` messages change it
        else { const w = Atomics.waitAsync(con, UNSHOWN, n, Math.min(left, 1000)); if (w.async) await w.value }
      }
    }
  }
}

// The page's end: calls draw(bytes) in the order the kernel wrote.
export function consoleReader (draw) {
  let next = 0
  const early = new Map()
  return ({ seq, bytes }) => {
    early.set(seq, bytes)
    for (let b; (b = early.get(next)); next = (next + 1) | 0) { early.delete(next); draw(b) }
  }
}
