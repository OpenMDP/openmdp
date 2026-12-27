// Compiled, not run: `npm run types` checks index.d.ts with it.
import { Node, type MessageState, type NodeError, type NodeErrorCode, type NodeEvent, type NodeStatus } from '../index.js'

const node: Node = Node.start({ storeDir: '/a', portFile: '/b' }, (event) => {
  switch (event.type) {
    case 'Delivered': {
      const data: Buffer = event.data
      const from: string | undefined = event.from
      if (event.viaInferred === 'Direct') node.sendBytes(event.peer, data)
      return from
    }
    case 'MessageEnded': {
      const state: MessageState = event.state
      return state === 'Accepted'
    }
    case 'NoRoute':
      // @ts-expect-error: it has no other field
      return event.peer
  }
})

Node.startWithServices(
  {
    storeDir: '/a', portFile: '/b', storeRoot: '/', port: 4000, bindAddress: '127.0.0.1', initiationTimeoutMs: 30_000,
    gateWaitMs: 60_000, storeKey: new Uint8Array(32), allowLegacyV1Introductions: false, messages: { dir: '/m', applications: ['a'] },
  },
  { relay: true, relayBytesPerHour: 1n },
  (event: NodeEvent) => console.log(event),
)

const status: NodeStatus = node.status()
const peer: bigint = status.peers[0].peer
const id: bigint = node.send(peer, 'x')
const message: string = node.sendMessage(peer, 'a', new Uint8Array(1))
const state: MessageState | null = node.messageState(peer, message)
const made: bigint | null = node.compareIntroduction(id, true)
const code: NodeErrorCode = ({} as NodeError).code
console.log(state, made, code)

// @ts-expect-error: a peer is a bigint
node.send(1, 'x')
// @ts-expect-error: portFile is missing
Node.start({ storeDir: '/a' }, () => {})
