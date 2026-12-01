// Network backend for host2.js: Ethernet frames over a WebSocket to tools/unkernel-relay.js's /tap path, which gives
// the page its own TAP on the sandbox (NAT through table ip joos). The relay's first message is text,
// {"tap","node","ip","gw"}; then every binary message, both ways, is one Ethernet frame. (host.js's ?net= code, moved.)
//
//   const net = await connect({ url: 'ws://host:8096/tap', onFrame (frame) {}, log })
//   net.ip, net.gw, net.send(frame), net.stats, net.close()   (the same interface as net-wg.js)

export async function connect ({ url, onFrame, log = () => {} }) {
  const stats = { tx: 0, rx: 0, dropped: 0 }
  const ws = new WebSocket(url)
  ws.binaryType = 'arraybuffer'
  const hello = await new Promise((resolve, reject) => {
    let cfg = null
    ws.onerror = () => reject(new Error(`network relay ${url}: connection failed`))
    ws.onclose = () => { log(`network relay closed: ${JSON.stringify(stats)}`); if (!cfg) reject(new Error(`network relay ${url} closed before its hello`)) }
    ws.onmessage = e => {
      if (typeof e.data === 'string') { cfg = JSON.parse(e.data); resolve(cfg); return }
      stats.rx++
      onFrame(new Uint8Array(e.data))
    }
  })
  log(`network: ${hello.tap} on the relay, guest ${hello.ip} gw ${hello.gw}`)
  return {
    ip: hello.ip, gw: hello.gw, stats,
    send (frame) { // send() copies the bytes
      if (ws.readyState !== 1 || ws.bufferedAmount > 4 << 20) { stats.dropped++; return }
      ws.send(frame)
      stats.tx++
    },
    close () { ws.close() }
  }
}
