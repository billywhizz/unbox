# The guest: what a machine boots, and a full Alpine on it

A machine is a Linux kernel (`kernel.wasm`: Linux 7.3 compiled to WebAssembly, running aarch64 programs through an
emulator) and a small initramfs (`initrd.cpio`). This describes what's in the initramfs, how a machine starts, and how
to go from that to a full Alpine Linux that is there again after every restart.

## What's in `initrd.cpio`

| path | what |
|---|---|
| `/init` | joos init (static aarch64, 66 KB): mounts, the disk, then the program |
| `/bin/busybox` | BusyBox 1.37.0 (static aarch64, 636 KB); about 145 applets as symlinks in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`: a shell (`sh`/`ash`), core utilities, `ip`, `ping`, `wget`, `netcat`, `tar`, `gzip`, `vi`, `fdisk`, `mkfs.ext2`, `chroot`, ... |
| `/bin/kwnet-offload` | turns the network device's offloads off, then runs its arguments (the page starts the shell through it) |
| `/bin/setup-alpine` | downloads and sets up Alpine Linux in a directory (below) |
| `/bin/setup-ssh` | installs dropbear (SSH) inside Alpine and makes a client key (run it inside Alpine) |
| `/etc/profile` | the prompt (PS1), `alias ll="ls -lah"`, `alias vi=vim` where vim exists, `LANG=en_US.UTF-8`; `setup-alpine` copies it into Alpine |
| `/etc/passwd`, `/etc/group` | `root` only |
| `/etc/resolv.conf` | `nameserver 8.8.8.8` |
| `/dev/*` | console, null, zero, full, random, urandom, tty, ptmx (the rest comes from devtmpfs) |

The list of applets: `ls /bin /sbin /usr/bin /usr/sbin` in a machine. Not there: `apk`, `bash`, `curl`, an SSH
server, a compiler. That's what Alpine is for.

## How a machine starts

1. The kernel unpacks the initramfs into RAM and runs `/init`.
2. **init** mounts `/proc`, `/sys`, `/dev` (devtmpfs) and `/dev/pts`, and sets the hostname (`unkernel`).
3. **With a disk** (the machine has one: landing page), init makes `/dev/wda`, formats it on the very first boot
   (`mkfs.ext2`, label `joos-root`; a blank disk only), and mounts it on **`/root`**. Without a disk, `/root` is in
   RAM like everything else, and is gone when the machine stops.
4. init runs the program, `cd /root`, as root. In unbox that is a short `sh -c` script from the page that gives
   `eth0` the machine's address (`10.x.y.z/8`, default route via `10.0.0.1`), then `kwnet-offload eth0 /bin/sh -l`.
5. **The login shell** (`sh -l`) reads `/etc/profile`, then **`$HOME/.profile` = `/root/.profile`**: on the disk, if
   the machine has one. That file is how you make anything happen at every start (below).
6. When the shell exits, init stops everything, syncs the disk and powers the machine off.

## A full Alpine, step by step

### 1. Make the machine (landing page)

- **Memory: 512 MiB or more.** `setup-alpine` warns below 400 MiB; package installs and Node need room.
- **Disk: 1G or more** (2G, 4G for more packages; or an existing one from the disks list, e.g. a clone of a disk
  that already has Alpine on it). Alpine then lives on the disk, at `/root/alpine`, and survives
  restarts. **Without a disk Alpine lives in RAM** and is limited by the machine's memory: this is the "256 MB"
  ceiling you hit with a small machine. A disk's size is fixed when the machine is made; it's stored sparsely, so
  unused space costs nothing.
- **Internet: through an exit.** Downloading Alpine and packages needs the internet, which machines only reach
  through an exit: keep "use the relay's exit when it has one" on (landing page) with a relay running `--exit`, or
  give an exit's address. Check in the machine: `ping -c 1 8.8.8.8`.

### 2. Install Alpine

```sh
setup-alpine                       # downloads Alpine 3.24.4 (aarch64 minirootfs), checks its SHA-256,
                                   # unpacks it into /root/alpine, mounts /proc, /sys, /dev in it, apk update
setup-alpine bash vim git nodejs npm    # the same, then apk add these (any time later too)
```

The download uses plain HTTP (busybox `wget` can't do TLS with Alpine's CDN) and is checked against the pinned
SHA-256; `apk` inside Alpine then uses HTTPS. `ALPINE_VERSION=latest setup-alpine` takes the newest release instead
(checked only as well as the HTTP channel allows). Running it again skips what's done.

### 3. Use it

```sh
setup-alpine -e                    # (re)mount and enter Alpine: a login shell in the chroot
```

Inside you have Alpine's `apk`, and whatever you installed (`bash`, `vim`, `node`, ...). Alpine's root is the
machine's `/root/alpine`, bind-mounted onto itself so that `df` inside Alpine shows the disk as `/`; Alpine's home
directory (where `setup-alpine -e` starts you) is `/root/alpine/root`. The prompt and aliases are the machine's: `setup-alpine` copies the machine's `/etc/profile` into Alpine as
`/etc/profile.d/unbox.sh` every time it runs (Alpine's own profile sets its PS1 first, then reads `profile.d`), so an
Alpine set up with an older initramfs gets it on the next `setup-alpine -e`. Your own settings for Alpine go in
Alpine's `/root/.profile` or another file in its `/etc/profile.d/`. `exit` brings you back to the busybox shell.

### 4. Enter Alpine automatically at every start

With a disk, `setup-alpine` does this for you: it adds the line `setup-alpine -e` to the machine's `/root/.profile`
(once; it says so when it does). By hand, or with an Alpine set up by an older initramfs:

```sh
echo 'setup-alpine -e' >> /root/.profile
```

`/root/.profile` is on the disk, and the login shell runs it at every start (step 5 above). `setup-alpine -e` only
remounts and enters (no network needed once Alpine is unpacked). When you `exit` Alpine you're back in the busybox
shell; `exit` there stops the machine. To stop entering Alpine automatically, delete that line from `/root/.profile`
in the busybox shell (running `setup-alpine` again adds it back).

### 5. Stopping and starting

- **`exit`** (from the busybox shell) stops the machine cleanly: the disk is synced. `poweroff` and `reboot` don't
  work here (busybox wants an init it can talk to: "can't execute /sbin/telinit").
- **Suspend** (the button in the machine tab) keeps everything: running programs, the Alpine shell, open files.
  Opening the machine again resumes exactly there.
- Closing or reloading the tab without either is like pulling the plug: run `sync` first if you've just written
  files.

### 6. SSH (inside Alpine)

`setup-ssh` (from inside Alpine: it uses `apk`) installs dropbear, makes a client key in `~/.ssh` and asks for a
password. Reaching an SSH server in a machine from outside needs a route to the machine's address (another machine,
or the exit's host): see PLAN.

## Quirks

- `/etc/passwd` names `/bin/bash` as root's shell; nothing uses it (init starts `/bin/sh -l`).
- busybox `wget` can't fetch most HTTPS sites (its TLS is too old for modern servers); use Alpine's `wget`/`curl`.
- The machine's memory is at most 4 GiB (a 32-bit WebAssembly memory).
