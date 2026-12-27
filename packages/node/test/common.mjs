// What the tests share.
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { networkInterfaces, tmpdir } from 'node:os'
import { join } from 'node:path'
import { Node } from '../index.js'

export const APP = 'com.example.chat'

/**
 * An address at which two nodes on this machine reach each other. MDP gives
 * out no loopback address, so 127.0.0.1 does not do. On Windows a socket on
 * another address can bring up a firewall prompt: there the tests that need
 * one run only if MDP_TEST_ADDRESS names it.
 */
export const LAN =
  process.env.MDP_TEST_ADDRESS ??
  (process.platform === 'win32'
    ? undefined
    : Object.values(networkInterfaces()).flat().find((a) => a.family === 'IPv4' && !a.internal)?.address)

export const needsLan = { skip: LAN ? false : 'set MDP_TEST_ADDRESS to an address of this machine other than 127.0.0.1' }

/** A long text of many scripts, about 60 kB. */
export const LONG_TEXT = 'Grüße aus Köln, 世界 🙂, Ελλάδα, עברית, हिन्दी, e\u0301 — 0\r\n\t"x"\u0000. '.repeat(700)

export function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'openmdp-node-'))
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }))
  return dir
}

export function config(dir, name, bindAddress = '127.0.0.1') {
  return {
    storeDir: join(dir, `${name}-store`),
    portFile: join(dir, `${name}.port`),
    bindAddress,
    initiationTimeoutMs: 10_000,
    gateWaitMs: 10_000,
    messages: { dir: join(dir, `${name}-messages`), applications: [APP] },
  }
}

/** Events, or anything else, that a test waits for. */
export class Log {
  items = []
  #waiting = new Set()

  push = (item) => {
    this.items.push(item)
    for (const check of this.#waiting) check()
  }

  /** The first item, already here or still to come, that `matches`. */
  wait(matches, what = matches.toString(), ms = 60_000) {
    return new Promise((resolve, reject) => {
      const check = () => {
        const found = this.items.find(matches)
        if (found === undefined) return
        clearTimeout(timer)
        this.#waiting.delete(check)
        resolve(found)
      }
      const timer = setTimeout(() => {
        this.#waiting.delete(check)
        reject(new Error(`did not come: ${what}`))
      }, ms)
      this.#waiting.add(check)
      check()
    })
  }
}

/** A running node with its events, stopped at the end of the test. */
export function start(t, config, policy) {
  const log = new Log()
  const node = policy ? Node.startWithServices(config, policy, log.push) : Node.start(config, log.push)
  t.after(() => node.stop())
  return { node, log }
}

/** Pairs two nodes; the peers are `[b at a, a at b]`. */
export function pair(a, b) {
  const { peer: aAtB, answer } = b.pairingRespondText(a.pairingStart().text)
  const { peer: bAtA } = a.pairingCompleteBytes(answer.payload)
  return [bAtA, aAtB]
}

export async function exited(child, ms = 20_000) {
  if (child.exitCode !== null || child.signalCode !== null) return child.exitCode
  const [code] = await once(child, 'exit', { signal: AbortSignal.timeout(ms) })
  return code
}
