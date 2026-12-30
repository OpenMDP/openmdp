# openmdp-messages

Whole messages over [MDP](../mdp), the Mutual Datagram Protocol: text and long replies of up to about 281 kB, split, confirmed, sent again when something is lost, and kept through a restart at both ends. It implements `spec/08-messages.md`.

- A message arrives whole or not at all, with the name of the application it is for.
- It is offered once for as long as the receiver remembers its id: the last 1024 messages of each peer.
- The sender learns that the receiving application took it or refused it. Until then the state is `Waiting`. The layer never gives up by itself.
- With no session, messages of up to 32 parts (35 kB) go as sealed datagrams, also through a mutual peer that holds them. Longer ones wait for a session.

```toml
[dependencies]
openmdp = "0.1.1"
openmdp-messages = "0.1"
```

Like the core, the library performs no I/O, has no threads and reads no clock, except for the file storage you may choose to use.

```rust
let mut messages = Messages::start(FileStorage::open(dir)?, Options::new("com.example.chat"), now)?;
let id = messages.send(peer, "com.example.chat", text.as_bytes())?;

// After every call into the endpoint, for each `Event::Data { peer, data }`:
if !messages.receive(peer, &data, now) { /* other application data */ }
messages.poll(&mut endpoint, now);          // sends; then take out the endpoint's packets
while let Some(event) = messages.poll_event() {
    match event {
        Event::Message(m) => { /* store it under m.peer and m.id, then */ messages.accept(m.peer, &m.id)?; }
        Event::Ended { id, outcome, .. } => { /* Accepted or Refused */ }
    }
}
// Sleep until the earlier of endpoint.next_timer() and messages.next_timer().
```

`cargo run --example chat` runs two endpoints in one process. The crate documentation says how to drive the layer.

## What to know

- **Store, then accept.** `accept` tells the sender that your application has the message. After a crash before `accept` the message is offered again with the same id: look the id up, and only call `accept`. If your application's database implements `Storage`, taking the message and recording it are one transaction.
- **An open message takes a place.** Eight messages of a peer that you have neither accepted nor refused keep out its next.
- **`FileStorage` does not encrypt.** The text of messages is in its directory until they end. Put it in the app's private storage, outside backups.
- **Order is not kept.** Put a number in the data if you need one.
- Other data on the same pair must not begin with the byte `0x02`.
- `Accepted` tells the sender that the receiver was running.
