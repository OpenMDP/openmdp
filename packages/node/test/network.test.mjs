// Two nodes that reach each other over UDP.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { APP, LAN, LONG_TEXT, config, needsLan, pair, scratch, start } from './common.mjs'

const offered = (id) => (e) => e.type === 'MessageOffered' && e.id === id
const ended = (id) => (e) => e.type === 'MessageEnded' && e.id === id

test('bytes and whole messages both ways', needsLan, async (t) => {
  const dir = scratch(t)
  const a = start(t, config(dir, 'a', LAN))
  const b = start(t, config(dir, 'b', LAN))
  const [bAtA, aAtB] = pair(a.node, b.node)

  const every = Buffer.from(Array.from({ length: 256 }, (_, i) => 255 - i))
  for (const [from, to, peer, sender] of [[a, b, bAtA, aAtB], [b, a, aAtB, bAtA]]) {
    const id = from.node.sendBytes(peer, every)
    const got = await to.log.wait((e) => e.type === 'Delivered')
    assert.equal(got.peer, sender)
    assert.deepEqual(got.data, every)
    assert.equal(got.viaInferred, 'Direct')
    assert.ok(got.from.startsWith(`${LAN}:`))
    await from.log.wait((e) => e.type === 'Sent' && e.id === id)

    // 200 kB of every byte, and the long text.
    for (const data of [Buffer.alloc(200_000, every), Buffer.from(LONG_TEXT)]) {
      const id = from.node.sendMessage(peer, APP, data)
      assert.deepEqual(await to.log.wait(offered(id)), { type: 'MessageOffered', peer: sender, id, application: APP, data })
      assert.deepEqual(to.node.offeredMessages(), [{ peer: sender, id, application: APP, data }])
      assert.equal(to.node.acceptMessage(sender, id), true)
      assert.equal(to.node.acceptMessage(sender, id), false)
      assert.deepEqual(await from.log.wait(ended(id)), { type: 'MessageEnded', peer, id, state: 'Accepted' })
    }
  }

  const unwanted = a.node.sendMessage(bAtA, APP, Buffer.from('no thanks'))
  await b.log.wait(offered(unwanted))
  assert.equal(b.node.refuseMessage(aAtB, unwanted), true)
  assert.equal((await a.log.wait(ended(unwanted))).state, 'RefusedNotWanted')
})

test('both restart: a waiting message arrives, an undecided one comes again', needsLan, async (t) => {
  const dir = scratch(t)
  const [ca, cb] = [config(dir, 'a', LAN), config(dir, 'b', LAN)]
  let a = start(t, ca)
  let b = start(t, cb)
  const [bAtA, aAtB] = pair(a.node, b.node)
  const undecided = a.node.sendMessage(bAtA, APP, Buffer.from('undecided'))
  await b.log.wait(offered(undecided))
  b.node.stop()
  const waiting = a.node.sendMessage(bAtA, APP, Buffer.from(LONG_TEXT))
  a.node.stop()

  a = start(t, ca)
  b = start(t, cb)
  assert.deepEqual(a.node.unfinishedMessages(bAtA), [undecided, waiting])
  assert.equal((await b.log.wait(offered(undecided))).data.toString(), 'undecided')
  assert.equal((await b.log.wait(offered(waiting))).data.toString(), LONG_TEXT)
  for (const id of [undecided, waiting]) {
    b.node.acceptMessage(aAtB, id)
    assert.equal((await a.log.wait(ended(id))).state, 'Accepted')
  }
  assert.deepEqual(a.node.unfinishedMessages(bAtA), [])
})
