// Node.js and Rust: this process and a separate one of `rust-peer/`.
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { APP, LAN, LONG_TEXT, Log, config, exited, needsLan, scratch, start } from './common.mjs'

function build() {
  const manifest = fileURLToPath(new URL('rust-peer/Cargo.toml', import.meta.url))
  const cargo = spawnSync('cargo', ['build', '--release', '--message-format=json', '--manifest-path', manifest], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
    maxBuffer: 1 << 28,
  })
  assert.equal(cargo.status, 0, 'cargo builds the Rust peer')
  return cargo.stdout.split('\n').filter(Boolean).map((line) => JSON.parse(line)).findLast((m) => m.executable).executable
}

const PROGRAM = build()

class RustPeer {
  events = new Log()
  #answers = new Log()
  #asked = 0

  constructor(t, dir, address) {
    mkdirSync(dir, { recursive: true })
    this.child = spawn(PROGRAM, [dir, address, APP], { stdio: ['pipe', 'pipe', 'inherit'] })
    t.after(() => this.child.kill())
    createInterface({ input: this.child.stdout }).on('line', (line) => {
      const [kind, ...words] = line.split(' ')
      if (kind === 'event') this.events.push(words)
      else this.#answers.push({ kind, words, at: this.#answers.items.length })
    })
  }

  async ask(...words) {
    const at = this.#asked++
    this.child.stdin.write(`${words.join(' ')}\n`)
    const answer = await this.#answers.wait((a) => a.at === at, words[0])
    assert.equal(answer.kind, 'ok', answer.words.join(' '))
    return answer.words
  }

  /** The words of the first event of that name whose id (or data) is `value`. */
  event(name, value) {
    return this.events.wait((e) => e[0] === name && e[2] === value, `${name} from Rust`)
  }

  async stop() {
    this.child.stdin.end()
    assert.equal(await exited(this.child), 0)
  }
}

const hex = (data) => Buffer.from(data).toString('hex')

test('Node.js and Rust exchange bytes and messages, with Rust restarted between', needsLan, async (t) => {
  const dir = scratch(t)
  const { node, log } = start(t, config(dir, 'node', LAN))
  let rust = new RustPeer(t, join(dir, 'rust'), LAN)

  // Node.js shows the code, Rust answers.
  const [nodeAtRust, answer] = await rust.ask('respond', node.pairingStart().text)
  const { peer } = node.pairingCompleteText(answer)
  const offered = (id) => log.wait((e) => e.type === 'MessageOffered' && e.id === id, 'a message from Rust')
  const ended = (id) => log.wait((e) => e.type === 'MessageEnded' && e.id === id, 'an answer from Rust')

  const both = async (round) => {
    const bytes = Buffer.from([0, 255, 128, round, 10, 13])
    node.sendBytes(peer, bytes)
    assert.equal((await rust.event('Delivered', hex(bytes)))[1], nodeAtRust)
    await rust.ask('send', nodeAtRust, `${hex(bytes)}aa`)
    const got = await log.wait((e) => e.type === 'Delivered' && e.data.length === 7 && e.data[3] === round)
    assert.equal(got.peer, peer)
    assert.equal(hex(got.data), `${hex(bytes)}aa`)

    const text = `${round}: ${LONG_TEXT}`
    const id = node.sendMessage(peer, APP, Buffer.from(text))
    assert.deepEqual(await rust.event('MessageOffered', id), ['MessageOffered', nodeAtRust, id, APP, hex(text)])
    assert.deepEqual(await rust.ask('accept', nodeAtRust, id), ['true'])
    assert.equal((await ended(id)).state, 'Accepted')

    const [back] = await rust.ask('message', nodeAtRust, APP, hex(text))
    assert.equal((await offered(back)).data.toString(), text)
    assert.equal(node.acceptMessage(peer, back), true)
    assert.deepEqual(await rust.event('MessageEnded', back), ['MessageEnded', nodeAtRust, back, 'Accepted'])
  }
  await both(1)

  await rust.stop()
  const waiting = node.sendMessage(peer, APP, Buffer.from('for later: 世界'))
  assert.equal(node.messageState(peer, waiting), 'Waiting')
  rust = new RustPeer(t, join(dir, 'rust'), LAN)
  assert.equal((await rust.event('MessageOffered', waiting))[4], hex('for later: 世界'))
  await rust.ask('accept', nodeAtRust, waiting)
  assert.equal((await ended(waiting)).state, 'Accepted')
  await both(2)
  await rust.stop()
})

test('Node.js and Rust pair, and exchange text in files', async (t) => {
  const dir = scratch(t)
  const { node, log } = start(t, config(dir, 'node'))
  const rust = new RustPeer(t, join(dir, 'rust'), '127.0.0.1')

  // Rust shows the code, Node.js answers.
  const { peer, answer } = node.pairingRespondText((await rust.ask('offer'))[0])
  const [nodeAtRust] = await rust.ask('complete', answer.text)
  const text = 'Grüße, 世界 🙂'
  assert.deepEqual(await rust.ask('file-in', hex(node.fileOut(peer, text))), ['true'])
  assert.equal((await rust.event('Delivered', hex(text)))[1], nodeAtRust)
  const [file] = await rust.ask('file-out', nodeAtRust, hex(text))
  assert.equal(node.fileIn(Buffer.from(file, 'hex')), true)
  assert.equal((await log.wait((e) => e.type === 'Delivered')).text, text)
  await rust.stop()
})
