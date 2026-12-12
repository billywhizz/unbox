# unbox

Tiny Linux machines in browser tabs, connected peer to peer.

Each machine is a Linux kernel compiled to WebAssembly ([unkernel](https://github.com/pithings/unkernel): Linux 7.3
with an aarch64 CPU emulator for user space) booting busybox in a tab, in about a third of a second. Machines reach
each other directly over WebRTC data channels with WireGuard inside. A small relay only introduces them, and nobody
reaches your machine unless you allow it.

Needs a recent Chrome (WebAssembly JSPI, Ed25519 in WebCrypto).

## Try it

Open the page, make an identity (a key pair that stays in your browser; take the backup it offers), make a machine
and open it. Its status line shows a link: anyone who opens it can ask to connect, and you get an
allow / block / ignore prompt. Then, in the guests: `ip addr`, `ping <the other machine's 10.x address>`.

## How it works

- **Identity**: an Ed25519 key pair made with WebCrypto, the private key stored non-extractable in IndexedDB. The
  public key (base64url) is your id; machine `n` (0-15) is `<id>.<n>`. A backup is the private key encrypted under a
  passphrase (PBKDF2 + AES-GCM), downloaded once when the identity is made.
- **Addresses**: derived from the identity, so any page can check them: a /28 per identity in 10.0.0.0/8 (20 bits of
  SHA-256 of the public key), machine `n` at offset `n`. Every guest routes through a made-up gateway, 10.0.0.1.
- **Relay** (`relay.js`): a tab proves it holds its identity key (signs a challenge) and can then send small JSON
  messages to other connected addresses. It stores nothing, keeps no peer list, and never sees machine traffic.
- **Knock**: to connect, a machine sends a knock signed by its identity, carrying its WireGuard public key (new on
  every page load). The other side checks the signature, asks you unless its allow-list already allows that identity,
  and answers with its own signed key. The two pages then set up WebRTC (signaling through the relay) and WireGuard
  (sanstun, compiled to wasm) over an unreliable data channel. Each side pins the other's key from the signed
  messages, so the relay can only drop messages, not get in the middle.
- **Machines and disks**: memory and an optional disk per machine; one tab per machine. Disks are their own objects
  (kept in IndexedDB): attach one to a stopped machine, clone it, download it as a gzipped raw image (an ext4 image
  after `gunzip`; a sparse disk compresses to almost nothing), or upload one.

## Run your own

Only Node.js (22 or later) is needed: no dependencies, no build step, and on your own network no certificate or DNS name.

```sh
git clone https://github.com/billywhizz/unbox && cd unbox
node relay.js
```

It prints links like `https://billywhizz.io/unbox/?relay=ws://192.168.1.10:4000`. Open one, allow access to your local
network when Chrome asks, and make a machine. Links you copy for others name your relay too. (You can also put the
address, `192.168.1.10:4000`, in the landing page's relay field.)

Use the IP address, not a name: Chrome lets an https page use a relay without a certificate only on `localhost`, private
IP addresses and `.local` names.

### A relay for everyone

Beyond your own network the relay needs a name and a certificate browsers trust (Let's Encrypt, for example), and a port
they can reach: TCP 4000, and UDP 3478 for STUN, which tells browsers behind a router their public address:

```sh
node relay.js --cert fullchain.pem --key privkey.pem      # wss:// on port 4000, STUN on UDP 3478
```

Most home and office networks can then connect directly. Some (both sides behind strict NAT) can't: there is no TURN server to
carry their traffic.

`node gen-cert.js relay.example.com` makes a self-signed `cert.pem` and `key.pem` for testing (each browser has to be told to
trust `cert.pem`).

### Your own pages

The repository root is the site, so GitHub Pages can serve it as it is; `DEFAULT_RELAY` in `identity.js` is the relay it uses,
and `node relay.js --site URL` prints links to it. Pages need a secure context, https or `localhost`:

```sh
node serve.js                                      # http://localhost:8095/, on this computer only
node serve.js --cert cert.pem --key key.pem        # https, for others
```

### An exit (optional, proof of concept)

An exit lets machines reach the network it runs on, and the internet if that network has it. Meant for a relay on a
private or protected network that you trust: its operator sees that traffic. Needs Linux, root, Node 26.1+ (for
`node:ffi`, which opens a TUN device), the one optional npm dependency node-datachannel (WebRTC for Node), and `ip`
and `nft` for routing and NAT.

```sh
npm install                                                     # node-datachannel, once
node relay.js --cert cert.pem --key key.pem --exit --exit-allow <identity>[,<identity>...]   # or --exit-allow-any
```

The relay runs the exit and announces it, and machines using that relay use it (the landing page can turn that off).
The exit is an ordinary peer with its own identity: machines connect to it over WebRTC with WireGuard inside, like
to each other. It can also run on its own, on any relay, for machines that name it (the landing page's exit field or
`?exit=<address>`):

```sh
node exit.js --relay wss://relay.example.com:4000 --allow <identity>   # prints its address
```

Stopping it removes what it set up: a TUN device, a 10.0.0.0/8 route, an nftables table `ip unbox_<tun>` with a masquerade
rule.

Other machines (10.0.0.0/8) are reached only over a direct link by default, never through the exit, so a broken link
shows instead of quietly going the long way. With "reach other machines through the exit when there's no direct link"
on (landing page) or `?exitmesh=1` on a machine link, they go to the exit too: its kernel routes them back out of
the TUN to that machine (masqueraded, so they arrive from the exit's address) if the exit has a link to it. That also
reaches a 10.x network on the exit's side, if a route more specific than the TUN's /8 leads to it.

Tests (`tests/`, plain node; `npm test` runs those that need nothing special):

- `relay-test.js`: the relay protocol (challenge, delivery, offline, limits, every refusal).
- `gen-cert-test.js`: the certificate's fields and file handling; relay.js and serve.js over TLS with it.
- `serve-test.js`: what serve.js serves and refuses (keys, dot-paths), gzip, ETags, cache headers.
- `p2p-test.js`: identities and backups, knocks, WireGuard and routing between pages (worker threads, IndexedDB and
  WebRTC faked), a relay that starts late, peers reconnecting after either side is suspended and resumed.
- `disks-test.js`: disks as their own objects: old machines converted, attach/detach rules, clone, export as a raw
  image (gzip), import.
- `suspend-test.js` (`npm run test:suspend`, Node 26): the real machine.js and kernel.js under Node (JSPI) with stand-ins for the
  page: boot, leave state, suspend, resume in a second page, check the state (and with `--disk`, the disk).
- `worker-test.js` (`npm run test:worker`, Node 26): kernel.js in a thread of its own: the page's thread stays free while
  the guest is busy, network frames both ways, a flood of output waits for the terminal, ^C; with `--cpus N` on several
  CPUs, with suspend and resume.
- `isolate-test.js`: which responses the service worker changes, and when a page reloads for it.
- `exit-test.js` (`npm run test:exit`): a guest pings 8.8.8.8 through a real exit, the relay's (`--exit`) and a standalone
  one; needs root, Node 26.1+,
  node-datachannel, `ip` and `nft`, and skips without them.

## Files

| file | what |
|---|---|
| `index.html`, `home.js` | landing page: identity, machines, allowed peers, relay |
| `machine.html`, `machine.js` | one machine, the page's side: terminal, status bar, identity, knocks, network |
| `kernel.js`, `kernel-worker.js` | the kernel's host, in a Web Worker: WASI, JSPI task switching, disk, suspend and resume |
| `cpu.js`, `cpu-worker.js` | an extra CPU of a machine with several, each in a Web Worker of its own |
| `console.js` | console output from the CPUs' workers to the terminal: order, and waiting while it is behind |
| `isolate.js`, `sw.js` | cross-origin isolation, which shared memory (several CPUs) needs: a service worker adds the headers |
| `jit.js` | hot guest code compiled to wasm (`?jit=0` on a machine's link turns it off) |
| `net-p2p.js` | the network: relay, knocks, WebRTC, WireGuard, ARP and routing for the guest |
| `identity.js` | identity, backup, addresses, machines, disks (records), allow-list, settings (IndexedDB) |
| `disks.js` | what's on a disk: usage, clone, export as a raw image, import |
| `sanstun.js`, `sanstun.wasm` | WireGuard (sanstun) in wasm |
| `kernel.wasm`, `kernel-smp.wasm`, `initrd.cpio` | the kernel (one CPU; several) and the initramfs (joos init + busybox): see [GUEST.md](GUEST.md), also for a full Alpine |
| `GUEST.md` | what a machine boots, and step by step to a full Alpine that is there after every restart |
| `cpio.js` | reads and writes cpio (newc) archives (node or lo) |
| `relay.js` | the relay |
| `serve.js` | a static file server for development (gzip, ETags, optional TLS) |
| `exit.js` | an exit: a mesh peer that routes machines onto its network (TUN + NAT; `relay.js --exit` or on its own; optional) |
| `gen-cert.js` | a self-signed TLS certificate and key (X.509 v3, ECDSA P-256, subjectAltName) |
| `xterm.js`, `xterm.css`, `addon-fit.js` | the terminal |

## Licence

MIT for unbox's own code. The kernel and busybox are GPL-2.0, sanstun Apache-2.0, xterm.js MIT: see
[.licenses/THIRD-PARTY.md](.licenses/THIRD-PARTY.md) for each, with the sources and configurations they were built from.
