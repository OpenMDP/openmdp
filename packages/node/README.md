# @openmdp/node

An MDP endpoint for Node.js: sealed datagrams and whole messages between paired devices, with no servers. Node.js 22 or later on Windows x64, Linux x64 and arm64 (glibc 2.28 or later) and macOS (arm64 and x64), prebuilt; no Rust needed.

Delivery of single datagrams is best effort, at most 1169 bytes each; [messages](#messages) are larger and confirmed. There has been no independent security audit.

## Install

```sh
npm install @openmdp/node
```

## Use

A chat in the terminal. Run it on two machines; `node chat.mjs show` on one, `node chat.mjs type` on the other:

```js
// chat.mjs
import { mkdirSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import { Node } from '@openmdp/node'

const APP = 'com.example.chat'
const dir = join(homedir(), '.example-chat')
mkdirSync(dir, { recursive: true })

const node = Node.start(
  {
    storeDir: join(dir, 'pairs'),
    portFile: join(dir, 'port'),
    messages: { dir: join(dir, 'messages'), applications: [APP] },
  },
  (event) => {
    if (event.type === 'MessageOffered') take(event)
    if (event.type === 'MessageEnded') console.log(`(${event.state})`)
    if (event.type === 'EventsDropped') node.offeredMessages().forEach(take)
    if (event.type === 'Error') console.error(event.what)
  },
)

function take({ peer, id, data }) {
  console.log(`> ${data}`)         // store it first, unique on (peer, id)
  node.acceptMessage(peer, id)     // only now the sender is told
}

const terminal = createInterface({ input: process.stdin, output: process.stdout })
let peer = node.status().peers[0]?.peer
if (peer === undefined && process.argv[2] === 'show') {
  console.log(`Type this on the other machine:\n${node.pairingStart().text}`)
  peer = node.pairingCompleteText(await terminal.question('Its answer: ')).peer
} else if (peer === undefined) {
  const result = node.pairingRespondText(await terminal.question('The code on the other machine: '))
  console.log(`Type this on the other machine:\n${result.answer.text}`)
  peer = result.peer
}

terminal.on('line', (line) => node.sendMessage(peer, APP, Buffer.from(line)))
terminal.on('close', () => node.stop())
```

[`examples/two-nodes.mjs`](examples/two-nodes.mjs) does the same between two nodes in one process.

- Peers, ids and byte counts are `bigint`. Data goes in as `Uint8Array` or `Buffer` and comes out as `Buffer`. Events are plain objects with a `type`; `index.d.ts` describes them all.
- A failed call throws an `Error` whose `code` is one of `Config`, `Store`, `Bind`, `NotRunning`, `NoCeremony`, `PayloadRejected`, `Pairing`, `Busy`, `FileRefused` and `Messages`. An argument of the wrong type throws another `code`.
- Calls block the JS thread until the node has answered, usually well under 100 ms. They never wait for the network, a peer or `onEvent`, and may be made inside `onEvent`. An error that `onEvent` throws is an uncaught exception.
- A running node keeps the process alive. After `stop()` the last events arrive and the process can exit.
- One process at a time can have a `storeDir` open; for another, `start` throws `Store`.
- `sendBytes(peer, bytes)` sends one datagram, which arrives as `Delivered`.

**Pairing.** One side shows a code (`pairingStart`), the other answers it (`pairingRespondText`) and shows the answer, and the first completes with that (`pairingCompleteText`). For QR codes use `payload` and the calls that end in `Bytes`. Codes are shown on a screen and typed or scanned from it, never sent. `pairingRespondText` is refused while a pairing of the node's own is open: call `pairingCancel()` first.

**Network.** The node binds one UDP port on the machine's current address and follows it when it changes; `bindAddress` and `port` fix them. Pairing codes never contain a loopback address, so two nodes on `127.0.0.1` do not find each other. Windows may ask whether to let the program through the firewall.

**Introducing two peers:** `node.introduce(first, second)`. Each gets `IntroOffered`, accepts, gets `IntroCode`, and compares the code with the other person before `compareIntroduction`.

**Relaying and holding for peers:** `Node.startWithServices` or `node.setServices`. Off by default.

**The store** holds the secrets of the pairs. Never back it up or copy it: two copies of a pair break its encryption. `storeKey` encrypts it with a key of yours.

## Messages

Whole messages of any bytes, kept through restarts, with an answer that the other application took them. Give the node a directory and your application's name for them at every start.

- Write a message to your own history first, unique on `(peer, id)`, then accept it. After a crash between the two it is offered again with the same id. Eight messages from a peer that are neither accepted nor refused keep out its next.
- `Waiting` is not an error: the peer is away, or has not decided. The node goes on by itself, also after a restart, until the message ends or you call `cancelMessage`. `messageState(peer, id)` tells what a missed `MessageEnded` said.
- Messages can arrive in any order. If order matters, put a number or a time in the data.
- Messages not yet accepted are offered again after every start. Call `offeredMessages()` after `EventsDropped`.
- The text of messages is stored unencrypted in `messages.dir` until they end or are accepted. Keep it out of backups, and outside `storeDir`.
- At most about 281 kB. Without a moment when both sides are online together, about 35 kB, and then only through a peer that holds packets for the two.
- With messages on, what you send with `sendBytes` or `send` must not begin with the byte `0x02`: it would be taken for a part of a message.

## Working on it

The package is a thin layer over `ref/mdp-ffi`, made with [NAPI-RS](https://napi.rs). `index.js` and `index.d.ts` are generated from `src/lib.rs` and `types-header.d.ts`: never edit them. With Rust installed:

```sh
npm install
npm run build
npm run types
npm test
```

The tests that send over UDP need an address other than loopback. On Windows they are skipped unless `MDP_TEST_ADDRESS` names one.

For a release, the workflow `node-release.yml` builds the `.node` file of each system in `napi.targets`, and `npm run release` makes one npm package per system and the main one from them, with the licenses of the Rust crates inside. All are tested as packed. Publishing is by hand, the main package last. The `.node` files are not in git.
