# OpenMDP

OpenMDP is the reference implementation of MDP, the Mutual Datagram Protocol.

MDP sends encrypted datagrams between two devices that have been paired, wherever those devices are at the moment. You address a peer, not an IP address. There are no accounts and no central servers. Jobs a server would normally do, such as finding a peer that moved or keeping a message for one that is offline, are done by a *mutual peer*: a device paired with both sides.

Delivery is best effort, as with UDP. MDP does not resend or order your data.

## State

This is version 0.x. The API and the protocol can still change.

**There has been no independent human security audit.** Do not rely on this code where a failure would put someone at risk.

What works today:

- Pairing with an offer and an answer, for example as QR codes or files.
- Encrypted sessions and single sealed datagrams, with keys from X25519 and ML-KEM-1024 together.
- Keeping a session when a device changes its address.
- Meeting, relaying and holding messages through a mutual peer.
- Introducing two peers to each other, checked by comparing a short code.
- Carrying a datagram as a file, with no network.
- Asking a home router for an open port (PCP, NAT-PMP, UPnP), and IPv6.
- Whole messages on top of the datagrams: split, confirmed, sent again when something is lost, and kept through a restart.
- A package for Node.js, [on npm](https://www.npmjs.com/package/@openmdp/node), and one for React Native apps on Android, not on npm yet.
- A demo app for Android.

How it was tested: automated tests, simulated networks with several kinds of NAT, and the real internet with a public mutual peer. In the internet test the two other endpoints were behind the same home router, so a direct path between two separate home networks has not been tested.
The demo app was tested on an Android emulator only, and its iOS side is not finished. The React Native package passed its self-test on an emulator and on one real phone. Messages between two real phones have not been tested. The Node.js package was tested with Node.js 22 on Windows x64, Linux x64 and arm64, and macOS arm64 and x64. On each, a Node.js program and a Rust program on the same machine exchanged messages.

## What MDP does not cover

- A network operator can see that two addresses exchange packets, and can block them.
- A mutual peer cannot read what it carries, but it can see which of its peers communicate, and it can drop or delay packets.
- Two devices that both block incoming traffic need a mutual peer to find each other.
- Someone who controls a device can read what is on it.
- Stored pairs must never be copied or restored from a backup. Two copies of one pair break its encryption.
- "Knocking", the demo's option for opening a path between two home routers, uses data even when idle: up to 20 packets in 15 minutes to open the path, then one packet of 139 bytes every 20 seconds.

[THESIS.md](THESIS.md) has the full list of guarantees and limits.

## Try it

You need [Rust](https://rustup.rs). The code is tested with Rust 1.96.

```sh
cd ref/mdp
cargo run --example two_endpoints
```

[Docs/CONNECTING.md](Docs/CONNECTING.md) shows how to connect two real computers with the command-line demo, `mdp-demo`.

## Use it from Rust

The package is `openmdp`; in code its name is `mdp`.

```toml
[dependencies]
openmdp = "0.1"
```

This is the whole of [`two_endpoints.rs`](ref/mdp/examples/two_endpoints.rs):

```rust
//! Two endpoints in one program: pair them, then carry one sealed datagram
//! from the first to the second as plain bytes, with no network.

use std::time::Duration;

use mdp::address::{Bearers, LocalNetwork};
use mdp::endpoint::{Endpoint, Event, Options, PeerId};
use mdp::handshake::Config;
use mdp::pairing::Ceremony;
use mdp::rendezvous::Services;
use mdp::store::FileStore;

fn open(dir: &std::path::Path) -> Result<Endpoint<FileStore>, Box<dyn std::error::Error>> {
    let options = Options {
        handshake: Config::new(Duration::from_secs(30), Duration::from_secs(60)).ok_or("bad timers")?,
        persist_last_address: true,
        local: LocalNetwork::new(),
        bearers: Bearers { udp4: false, udp6: false },
        persist_introductions: true,
        services: Services::default(),
    };
    Ok(Endpoint::start(FileStore::open(dir)?, options, Duration::ZERO)?.0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("mdp-example-{}", std::process::id()));
    let (mut alice, mut bob) = (open(&dir.join("alice"))?, open(&dir.join("bob"))?);
    let (peer, now) = (PeerId(1), Duration::from_secs(1));

    // Pairing: an offer one way, an answer back. In real use the two people
    // carry these bytes themselves, for example as QR codes.
    let mut ceremony = Ceremony::start(0, &[])?;
    let offer = ceremony.payload().ok_or("no offer")?.to_vec();
    let (bobs_record, answer) = Ceremony::respond(&offer, 0, &[])?;
    let alices_record = ceremony.complete(answer.payload())?;
    alice.add_pair(peer, alices_record, now)?;
    bob.add_pair(peer, bobs_record, now)?;

    // One sealed datagram. Any way of moving the bytes will do.
    let packet = alice.send_file(peer, b"hello", now)?;
    bob.receive_file(&packet, now);
    while let Some(event) = bob.poll_event() {
        if let Event::Data { data, .. } = event {
            println!("bob received: {}", String::from_utf8_lossy(&data));
        }
    }

    drop((alice, bob));
    std::fs::remove_dir_all(dir)?;
    Ok(())
}
```

To send over a network, give the endpoint a UDP socket (`mdp::udp`) and run its loop. `ref/mdp/src/bin/mdp-demo.rs` is a complete program that does this.

## Other packages

`@openmdp/node` is on npm: `npm install @openmdp/node`. The other two are not published yet and are built from this repository; each README says how to use its package.

| Package | What it is for |
| --- | --- |
| [`@openmdp/react-native`](apps/mobile-demo/modules/react-native-mdp/) | MDP in a React Native app. Android only for now |
| [`openmdp-messages`](ref/mdp-messages/) | Rust: whole messages, longer than one datagram, with an answer that the other side took them |
| [`@openmdp/node`](packages/node/) | MDP in a Node.js program, with the same messages |

## What is here

| Path | What it is |
| --- | --- |
| [THESIS.md](THESIS.md) | What MDP is for, its rules and its limits |
| [spec/](spec/) | The specification |
| [ref/mdp/](ref/mdp/) | The Rust core and `mdp-demo` |
| [tests/vectors/](tests/vectors/) | Test vectors, and the Python programs that make them without using the Rust code |
| [ref/mdp-messages/](ref/mdp-messages/) | The message layer, in Rust |
| [ref/mdp-ffi/](ref/mdp-ffi/) | The core and the messages behind a small API for other languages |
| [packages/node/](packages/node/) | The Node.js package |
| [apps/mobile-demo/](apps/mobile-demo/) | The demo app (React Native) |

## Planned

First `openmdp-messages` on crates.io and `@openmdp/react-native` on npm. After that a local background program for other languages, then Python, Kotlin and Swift. There are no dates.

## Security problems

Please do not open a public issue. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), as you choose. Contributions are accepted under the same terms; see [CONTRIBUTING.md](CONTRIBUTING.md).
