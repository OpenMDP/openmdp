// Two endpoints in one process: they pair, and send each other a message.
//   node examples/two-nodes.mjs
// They use this machine's network address; Windows may ask whether to allow it.
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Node } from '@openmdp/node'

const APP = 'com.example.chat'
const dir = mkdtempSync(join(tmpdir(), 'openmdp-example-'))

function open(name, greeting) {
  const node = Node.start(
    {
      storeDir: join(dir, `${name}-store`),
      portFile: join(dir, `${name}.port`),
      messages: { dir: join(dir, `${name}-messages`), applications: [APP] },
    },
    (event) => {
      if (event.type === 'Paired') node.sendMessage(event.peer, APP, Buffer.from(greeting))
      if (event.type === 'MessageOffered') {
        console.log(`${name} received: ${event.data}`) // a real application stores it here
        node.acceptMessage(event.peer, event.id)
      }
      if (event.type === 'MessageEnded') {
        console.log(`${name}'s message: ${event.state}`)
        if (++ended === 2) close()
      }
      if (event.type === 'Error') console.error(`${name}: ${event.what}`)
    },
  )
  return node
}

let ended = 0
const alice = open('Alice', 'Hello Bob, 你好 🙂')
const bob = open('Bob', 'Hello Alice, à bientôt')

// Between two people each code is shown on a screen, and typed or scanned.
const offer = alice.pairingStart()
const { answer } = bob.pairingRespondText(offer.text)
alice.pairingCompleteText(answer.text)

function close() {
  alice.stop()
  bob.stop()
  rmSync(dir, { recursive: true, force: true })
}
