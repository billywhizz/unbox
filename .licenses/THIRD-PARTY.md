# Licences

unbox's own code (the `.js`, `.html` and `.css` files in the repository root, except `xterm.js`, `xterm.css` and
`addon-fit.js`) is MIT: [LICENSE](LICENSE).

The repository also ships three binaries and the xterm.js terminal. They are separate works, distributed next to
unbox's code under their own licences, listed here with the notices those licences ask to travel with them.

## `kernel.wasm`, `kernel-smp.wasm`: Linux + unkernel (GPL-2.0)

The Linux kernel compiled to WebAssembly by [unkernel](https://github.com/pithings/unkernel), with its aarch64 CPU
emulator (kwemu) for user space.

- **Linux 7.3.8**, GPL-2.0 ([GPL-2.0.txt](GPL-2.0.txt)), plus unkernel's patches (`kernel/patches/linux`, whose
  `arch/wasm` grew from [linux-wasm](https://github.com/joelseverin/linux-wasm) by Joel Severin), GPL-2.0-only.
- **kwemu** and unkernel's other kernel-side code: GPL-2.0-or-later, Copyright (C) 2026 Pooya Parsa.
- **Corresponding source**: unkernel at tag `v0.3.0-261207-8a09fc1` (commit
  `8a09fc177abc18a8b5b92dba0ddb2f1ee2a0ae2f`), which pins the Linux source and its patches and builds the kernel
  with `kernel/build.sh`, configured with its `kw_defconfig` plus our fragment [kernel-kw_joos.config](kernel-kw_joos.config)
  (passed as `KW_EXTRA_FRAGS`). The built module was then stripped of unkernel's bundled initramfs and of exports this
  host doesn't use, and run through binaryen's `wasm-opt --remove-unused-module-elements`; no code was changed by hand.
  Banner: `Linux version 7.3.8+ ... #8fe105c52161`.
- `kernel-smp.wasm` is the same source built for several CPUs (`kernel/build.sh smp`), with
  [kernel-kw_joos_smp.config](kernel-kw_joos_smp.config) in place of unkernel's `kw_smp.config`. Banner:
  `Linux version 7.3.8+ ... #74a49d95afde SMP`.

## `initrd.cpio`: the initramfs

An archive (no licence of its own) holding:

- **BusyBox 1.37.0**, GPL-2.0 ([GPL-2.0.txt](GPL-2.0.txt)), built for aarch64 (static, musl) with
  [busybox.config](busybox.config). Source: <https://busybox.net/downloads/busybox-1.37.0.tar.bz2>.
- **musl libc** (statically linked into the binaries), MIT: Copyright © 2005-2020 Rich Felker, et al.
- **joos init**, **kwnet-offload** and the configuration files (`/etc/profile`, `passwd`, `group`, ...): unbox's
  author's, MIT ([LICENSE](LICENSE)).

## `sanstun.wasm`: WireGuard in the page (Apache-2.0 and others)

- **sanstun** 0.1.1 (<https://github.com/firezone/sanstun>, from firezone/boringtun, from Cloudflare's BoringTun),
  Apache-2.0 ([Apache-2.0.txt](Apache-2.0.txt)), with its [NOTICE](sanstun-NOTICE.txt).
- The C API around it (`lib/sanstun/capi` in [lo](https://github.com/just-js/lo)), MIT ([lo-MIT.txt](lo-MIT.txt)).
- Rust crates compiled in (licences as their authors give them):
  - MIT OR Apache-2.0: blake2, block-buffer, cfg-if, chacha20, cipher, cmov, crypto-common, ctutils, digest, getrandom,
    hmac, hybrid-array, inout, once_cell, pin-project-lite, rand, rand_core, typenum, wasi
  - BSD-3-Clause: curve25519-dalek 5.0.0 ([text](rust-curve25519-dalek-5.0.0.txt)), x25519-dalek 3.0.0
    ([text](rust-x25519-dalek-3.0.0.txt)), subtle 2.6.1 ([text](rust-subtle-2.6.1.txt))
  - Apache-2.0 AND ISC: ring 0.17.14 ([text](rust-ring-0.17.14.txt)); ISC: untrusted 0.9.0 ([text](rust-untrusted-0.9.0.txt))
  - MIT: tracing 0.1.44 ([text](rust-tracing-0.1.44.txt)), tracing-core 0.1.36 ([text](rust-tracing-core-0.1.36.txt))
- The Rust standard library and wasi-libc (statically linked): MIT OR Apache-2.0.

## `xterm.js`, `xterm.css`, `addon-fit.js`: the terminal (MIT)

[xterm.js](https://github.com/xtermjs/xterm.js) 6.0.0 and `@xterm/addon-fit` 0.11.0, MIT ([xterm-MIT.txt](xterm-MIT.txt),
[xterm-addon-fit-MIT.txt](xterm-addon-fit-MIT.txt)). One change: `overviewRuler?.width||14` → `??14` in both files, so
a ruler width of 0 means no scrollbar.

## The machine host

`kernel.js` implements the host side of unkernel's kernel interface (WASI preview 1 and the `unkernel` imports); it
was written for unbox (ported from a host for the lo runtime), not copied. `jit.js` is a port of `js/core/jit.ts` from
unkernel's JavaScript SDK, and `cpu.js` follows its `js/core/cpu.ts`: MIT, Copyright (C) 2026 Pooya Parsa ([unkernel-MIT.txt](unkernel-MIT.txt)).
