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
- **Machines**: memory and an optional disk (kept in IndexedDB) per machine; one tab per machine.

## Run your own

Only Node.js (22 or later) is needed: no dependencies, no build step.

```sh
node gen-cert.js relay.example.com                 # a self-signed cert.pem + key.pem (trust cert.pem in your browser)
node relay.js --cert cert.pem --key key.pem        # wss:// on port 4000 (without --cert/--key: ws://)
node serve.js --cert cert.pem --key key.pem   # the pages over https
```

or with npm scripts

```sh
npm run gen-cert -- relay.example.com
npm run start-relay -- --cert cert.pem --key key.pem
npm run start-web -- --cert cert.pem --key key.pem
```

Pages need a secure context (https, or http on localhost). Point them at your relay by changing `DEFAULT_RELAY` in
`identity.js`, in the landing page's relay field, or with `?relay=wss://host:port` on a link. The repository root
is the site, so GitHub Pages can serve it as it is.

Tests: `node relay-test.js` (the relay protocol) and `node p2p-test.js` (identities, knocks, WireGuard and routing
between three pages, with IndexedDB and WebRTC faked).

## Files

| file | what |
|---|---|
| `index.html`, `home.js` | landing page: identity, machines, allowed peers, relay |
| `machine.html`, `machine.js` | one machine: the kernel's host (WASI, JSPI task switching, console, disk, network) |
| `net-p2p.js` | the network: relay, knocks, WebRTC, WireGuard, ARP and routing for the guest |
| `identity.js` | identity, backup, addresses, machines, allow-list, settings (IndexedDB) |
| `sanstun.js`, `sanstun.wasm` | WireGuard (sanstun) in wasm |
| `kernel.wasm`, `initrd.cpio` | the kernel and the initramfs (joos init + busybox) |
| `relay.js` | the relay |
| `serve.js` | a static file server for development (gzip, ETags, optional TLS) |
| `gen-cert.js` | a self-signed TLS certificate and key (X.509 v3, ECDSA P-256, subjectAltName) |
| `xterm.js`, `xterm.css`, `addon-fit.js` | the terminal |

## Licence

MIT for unbox's own code. The kernel and busybox are GPL-2.0, sanstun Apache-2.0, xterm.js MIT: see
[.licenses/THIRD-PARTY.md](.licenses/THIRD-PARTY.md) for each, with the sources and configurations they were built from.
