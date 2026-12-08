// The Web Worker of an extra CPU (kernel.js starts one for each; cpu.js).
import { runCpu } from './cpu.js'
runCpu(globalThis)
