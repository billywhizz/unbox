// The Web Worker that runs a machine's kernel (machine.js starts it; the messages: kernel.js).
import { runKernel } from './kernel.js'
runKernel(globalThis)
