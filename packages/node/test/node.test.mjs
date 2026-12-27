// One node, and two that need no network between them: on 127.0.0.1.
import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { Node } from '../index.js'
import { APP, LONG_TEXT, config, pair, scratch, start } from './common.mjs'

test('starts with the smallest configuration, and says what it is', async (t) => {
  const dir = scratch(t)
  // bindAddress only so that this test opens no other address.
  const { node, log } = start(t, { storeDir: join(dir, 'store'), portFile: join(dir, 'port'), bindAddress: '127.0.0.1' })
  assert.equal(log.items.length, 0, 'no event before start returns')
  const bound = await log.wait((e) => e.type === 'Bound')
  assert.match(bound.addr, /^127\.0\.0\.1:\d+$/)
  assert.equal(bound.keptPort, false)
  assert.deepEqual(await log.wait((e) => e.type === 'Ready'), { type: 'Ready', pairs: [], refused: [] })
  assert.deepEqual(node.status(), { bound: bound.addr, followsRoute: false, peers: [], heldForOthers: 0n, eventsDropped: 0n })
})

test('pairs by text and by bytes, and removes a pair', async (t) => {
  const dir = scratch(t)
  const a = start(t, config(dir, 'a'))
  const b = start(t, config(dir, 'b'))
  const [bAtA, aAtB] = pair(a.node, b.node)
  assert.equal(typeof bAtA, 'bigint')
  assert.deepEqual(await a.log.wait((e) => e.type === 'Paired'), { type: 'Paired', peer: bAtA })
  assert.deepEqual(await b.log.wait((e) => e.type === 'Paired'), { type: 'Paired', peer: aAtB })

  const offer = b.node.pairingStart()
  assert.ok(Buffer.isBuffer(offer.payload))
  assert.equal(offer.payload.toString('base64url'), offer.text)
  const second = a.node.pairingRespondBytes(new Uint8Array(offer.payload))
  assert.equal(b.node.pairingCompleteText(second.answer.text).answer, undefined)

  const [status] = a.node.status().peers
  assert.equal(status.peer, bAtA)
  assert.equal(status.version, 2)
  assert.equal(status.session, false)
  assert.deepEqual(status.holders, [])
  assert.equal(a.node.removePair(bAtA), true)
  assert.equal(a.node.removePair(bAtA), false)
  assert.deepEqual(a.node.status().peers.map((p) => p.peer), [second.peer])
})

test('carries text in a file', async (t) => {
  const dir = scratch(t)
  const a = start(t, config(dir, 'a'))
  const b = start(t, config(dir, 'b'))
  const [bAtA, aAtB] = pair(a.node, b.node)
  const text = 'Grüße, 世界 🙂'
  const file = a.node.fileOut(bAtA, text)
  assert.equal(b.node.fileIn(file), true)
  assert.equal(b.node.fileIn(file), false)
  assert.deepEqual(await b.log.wait((e) => e.type === 'Delivered'), {
    type: 'Delivered',
    peer: aAtB,
    data: Buffer.from(text),
    text,
    viaInferred: 'File',
  })
  assert.deepEqual(await a.log.wait((e) => e.type === 'FileWritten'), { type: 'FileWritten', peer: bAtA, len: BigInt(file.length) })
})

test('errors have the name of the reason as their code', (t) => {
  const dir = scratch(t)
  const ignore = () => {}
  const good = config(dir, 'a')
  const code = (call, code) => assert.throws(call, (e) => e instanceof Error && e.code === code && e.message.length > 0, code)

  code(() => Node.start({ ...good, storeDir: 'relative' }, ignore), 'Config')
  code(() => Node.start({ ...good, port: 65_536 }, ignore), 'Config')
  code(() => Node.start({ ...good, gateWaitMs: 1.5 }, ignore), 'Config')
  code(() => Node.start({ ...good, storeKey: new Uint8Array(31) }, ignore), 'Config')
  writeFileSync(join(dir, 'a file'), '')
  code(() => Node.start({ ...good, storeDir: join(dir, 'a file') }, ignore), 'Store')
  // An address of no machine (RFC 5737).
  code(() => Node.start({ ...good, bindAddress: '192.0.2.1' }, ignore), 'Bind')

  const { node } = start(t, good)
  code(() => Node.start(good, ignore), 'Store')
  code(() => node.pairingCompleteText('x'), 'NoCeremony')
  const offer = node.pairingStart()
  code(() => node.pairingCompleteText('x'), 'PayloadRejected')
  code(() => node.pairingRespondText(offer.text), 'Pairing')
  node.pairingCancel()
  code(() => node.introduce(1n, 2n), 'Pairing')
  code(() => node.fileOut(77n, 'x'), 'FileRefused')
  code(() => node.sendMessage(77n, APP, Buffer.from('x')), 'Messages')
  code(() => node.send(-1n, 'x'), 'InvalidArg')
  code(() => node.send(2n ** 64n, 'x'), 'InvalidArg')
  assert.throws(() => node.send(1, 'x'))
  assert.throws(() => new Node())
  assert.equal(node.setHolders(77n, [1n]), false)

  node.stop()
  node.stop()
  for (const call of [() => node.status(), () => node.send(1n, 'x'), () => node.offeredMessages()]) code(call, 'NotRunning')
})

test('serves as a holder only as told', (t) => {
  const { node } = start(t, config(scratch(t), 'a'), { hold: true, relayBytesPerHour: 5_000_000_000n })
  const { policy, heldItems, holdingFailed } = node.serviceStatus()
  assert.deepEqual(policy, { relay: false, hold: true, maxHeldItems: 4096, keepAcrossRestart: false, relayBytesPerHour: 5_000_000_000n })
  assert.equal(heldItems, 0n)
  assert.equal(holdingFailed, false)
  assert.equal(node.setServices({}).policy.hold, false)
})

test('a message waits through a restart, with its text word for word', async (t) => {
  const dir = scratch(t)
  const settings = { ...config(dir, 'a'), storeKey: new Uint8Array(32).fill(7) }
  let a = start(t, settings)
  const b = start(t, config(dir, 'b'))
  const [bAtA] = pair(a.node, b.node)
  const id = a.node.sendMessage(bAtA, APP, Buffer.from(LONG_TEXT))
  a.node.stop()

  a = start(t, settings)
  assert.deepEqual((await a.log.wait((e) => e.type === 'Ready')).pairs, [bAtA])
  assert.deepEqual(a.node.unfinishedMessages(bAtA), [id])
  assert.equal(a.node.messageState(bAtA, id), 'Waiting')
  assert.equal(a.node.messageState(bAtA, '00'.repeat(16)), null)
  assert.equal(a.node.cancelMessage(bAtA, id), true)
  assert.equal(a.node.messageState(bAtA, id), 'Cancelled')
})

test('calls never wait for events: thousands pile up behind a busy JS thread', async (t) => {
  const { node, log } = start(t, config(scratch(t), 'a'))
  const ids = Array.from({ length: 3000 }, () => node.send(77n, 'x'))
  // The queue to the JS thread is full by now, and nothing has emptied it.
  assert.equal(node.status().peers.length, 0)
  node.stop()
  assert.equal(log.items.length, 0)
  await log.wait((e) => e.type === 'NotSent' && e.id === ids.at(-1))
  assert.deepEqual(log.items.filter((e) => e.type === 'NotSent').map((e) => e.id), ids)
})

test('calls and stop work inside onEvent', async (t) => {
  const settings = config(scratch(t), 'a')
  const seen = await new Promise((resolve) => {
    const node = Node.start(settings, (event) => {
      if (event.type !== 'Ready') return
      const { bound } = node.status()
      node.stop()
      resolve(bound)
    })
  })
  assert.match(seen, /^127\.0\.0\.1:/)
  start(t, settings).node.stop()
})
