# @openmdp/react-native

An MDP endpoint for React Native: sealed datagrams between paired devices, with no servers. Android only for now (arm64-v8a and x86_64, prebuilt; no Rust needed). New Architecture, React Native 0.88 or later. No Expo needed.

Delivery of single datagrams is best effort, at most 1169 bytes each; [messages](#messages) are larger and confirmed. There has been no independent security audit.

## Install

```sh
npm install @openmdp/react-native @ubjs/react-native@0.31.0-8
```

`@ubjs/react-native` runs the bindings and must be a direct dependency of the app.

## Use

```ts
import { Node, NodeEvent, addNetworkChangeListener, getPaths, startEndpointService } from '@openmdp/react-native';

const { storeDir, storeRoot, settingsDir } = getPaths();
const node = Node.start(
  {
    storeDir, storeRoot, portFile: `${settingsDir}/port`,
    port: undefined, bindAddress: undefined, storeKey: undefined, allowLegacyV1Introductions: false, messages: undefined,
    initiationTimeoutMs: 30_000n, gateWaitMs: 60_000n,
  },
  { onEvent: (e) => { if (NodeEvent.Delivered.instanceOf(e)) receive(e.inner.peer, e.inner.data); } },
);
addNetworkChangeListener(() => node.networkChanged());
startEndpointService('Connected'); // keeps running in the background
node.sendBytes(peer, bytes);
```

**Pairing.** One person shows a code, the other scans it:

1. A: `node.pairingStart()`; show `payload` as a byte-mode QR code.
2. B: scan it with `QrScanner`, call `node.pairingRespondBytes(bytes)`, and show the `payload` of its `answer`.
3. A: scan that, call `node.pairingCompleteBytes(bytes)`.

Codes are shown on a screen and scanned from it, never sent. `pairingRespondBytes` is refused while a pairing of the device's own is open: call `pairingCancel()` first.

**Introducing two peers:** `node.introduce(first, second)`. Each gets `IntroOffered`, accepts, gets `IntroCode`, and compares the code with the other person before `compareIntroduction`.

**Relaying and holding for peers:** `Node.startWithServices` or `node.setServices`. Off by default.

The app asks for the `CAMERA` permission (scanner) and, from Android 13, `POST_NOTIFICATIONS` (the service's notification). The service has the type `specialUse`, which Google Play asks about.

Pairs live in `noBackupFilesDir`, which Android never backs up. Never copy them: two copies of a pair break its encryption.

## Messages

Whole messages of any bytes, kept through restarts, with an answer that the other app took them. Give the node a directory and your app's name for them, at every start:

```ts
import { MessageState } from '@openmdp/react-native';

// In the configuration of Node.start:
//   messages: { dir: `${storeRoot}/messages`, applications: ['com.example.chat'] }
const id = node.sendMessage(peer, 'com.example.chat', bytes); // stored; now it is sent until it ends

function take(m: { peer: bigint; id: string; data: ArrayBuffer }) {
  saveToHistory(m.peer, m.id, m.data); // unique on (peer, id): ignore one you already have
  node.acceptMessage(m.peer, m.id);    // only now the sender is told
}
// In onEvent:
if (NodeEvent.MessageOffered.instanceOf(e)) take(e.inner);
if (NodeEvent.MessageEnded.instanceOf(e)) showState(e.inner.peer, e.inner.id, e.inner.state);
if (NodeEvent.EventsDropped.instanceOf(e)) node.offeredMessages().forEach(take);
// And after every start:
node.offeredMessages().forEach(take);
```

- Write a message to your own history first, unique on `(peer, id)`, then accept it. After a crash between the two it is offered again with the same id. Eight messages from a peer that are neither accepted nor refused keep out its next.
- `MessageState.Waiting` is not an error: the peer is away, or has not decided. The node goes on by itself, also after a restart, until the message ends or you call `cancelMessage`. `messageState(peer, id)` tells what a missed `MessageEnded` said.
- Messages can arrive in any order. If order matters, put a number or a time in the data.
- Call `offeredMessages()` after every start and after `EventsDropped`.
- The text of messages is stored unencrypted in the app's sandbox until they end or are accepted. Keep `dir` under `storeRoot`, which is never backed up, and outside `storeDir`.
- At most about 281 kB. Without a moment when both devices are online together, about 35 kB, and then only through a peer that holds packets for the two.
- With messages on, what you send with `sendBytes` or `send` must not begin with the byte `0x02`: it would be taken for a part of a message.

## Working on it

`src/generated/` is generated from `ref/mdp-ffi` by uniffi-bindgen-react-native 0.31.0-8: never edit it. `src/platform/` and `android/` are written by hand. To build the libraries and the bindings again you need Rust with both Android targets, cargo-ndk and NDK 27.1.12297006 (`ANDROID_NDK_HOME`):

```sh
npm run ubrn:android
```

The `.so` files are not in git. `npm run release` then makes the npm package in `dist/`, with the license texts, and fails if a library is missing. The published packages are made by `.github/workflows/react-native-release.yml`.
