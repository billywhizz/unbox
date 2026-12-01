// Let `overviewRuler: { width: 0 }` mean "no scrollbar, no reserved space".
//
// xterm 6.0.0 and addon-fit 0.11.0 size the vertical scrollbar, and fit()
// reserves its width, with `overviewRuler?.width || 14`, so a width of 0
// falls back to 14 px. Changing `||` to `??` makes 0 mean 0 and leaves the
// default (option unset) at 14. The two operators are the same length, so
// the source maps stay valid.
//
// The served files are minified (lib/xterm.js is one 488 KB line), so this
// is a string replacement, not a unified diff. Idempotent; exits non-zero if
// a file matches neither the unpatched nor the patched text (new version).
//
// Usage (from repos/joos/web): node patches/xterm-scrollbar.mjs
import { readFileSync, writeFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), 'node_modules', '@xterm')

const min = ['overviewRuler?.width||14', 'overviewRuler?.width??14']
const targets = [
  ['xterm/lib/xterm.js', min],
  ['xterm/lib/xterm.mjs', min],
  ['xterm/src/browser/Viewport.ts', ['overviewRuler?.width || ViewportConstants', 'overviewRuler?.width ?? ViewportConstants']],
  ['addon-fit/lib/addon-fit.js', min],
  ['addon-fit/lib/addon-fit.mjs', min],
  ['addon-fit/src/FitAddon.ts', ['overviewRuler?.width || ViewportConstants', 'overviewRuler?.width ?? ViewportConstants']]
]

const count = (s, sub) => s.split(sub).length - 1
let failed = false
for (const [rel, [from, to]] of targets) {
  const path = join(root, rel)
  const text = readFileSync(path, 'utf8')
  const n = count(text, from)
  if (n === 1) {
    writeFileSync(path, text.replace(from, to))
    console.log(`patched  ${rel}`)
  } else if (n === 0 && count(text, to) === 1) {
    console.log(`already  ${rel}`)
  } else {
    console.error(`FAILED   ${rel}: ${n} matches of ${JSON.stringify(from)}`)
    failed = true
  }
}
process.exit(failed ? 1 : 0)
