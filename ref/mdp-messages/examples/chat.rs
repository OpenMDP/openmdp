//! Two endpoints in one process exchange a message and a long reply. The
//! "network" is a function call: a program puts a socket there
//! (`mdp::udp`) and sleeps until the next timer.
//!
//!     cargo run --example chat

use std::collections::VecDeque;
use std::error::Error;
use std::time::{Duration, Instant};

use mdp::address::{Address, Bearers, LocalAddress, LocalNetwork, encode_hints};
use mdp::endpoint::{self, Endpoint};
use mdp::handshake::Config;
use mdp::pairing::{Ceremony, PairRecord};
use mdp::store::FileStore;
use mdp_messages::{Event, FileStorage, Messages, Options, PeerId};

const APP: &str = "com.example.chat";

struct Node {
    name: &'static str,
    at: Address,
    peer: PeerId,
    endpoint: Endpoint<FileStore>,
    messages: Messages<FileStorage>,
}

impl Node {
    fn new(name: &'static str, port: u16, now: Duration) -> Result<Self, Box<dyn Error>> {
        let dir = std::env::temp_dir().join(format!("openmdp-messages-example-{}", std::process::id())).join(name);
        let options = endpoint::Options {
            handshake: Config::new(Duration::from_secs(10), Duration::from_secs(60)).ok_or("time limits")?,
            persist_last_address: true,
            persist_introductions: false,
            services: Default::default(),
            local: LocalNetwork::new(),
            bearers: Bearers::ALL,
        };
        let (endpoint, _) = Endpoint::start(FileStore::open(dir.join("pairs"))?, options, now)?;
        let messages = Messages::start(FileStorage::open(dir.join("messages"))?, Options::new(APP), now)?;
        Ok(Self { name, at: Address::Udp4 { ip: [10, 0, 0, 1], port }, peer: PeerId(1), endpoint, messages })
    }

    /// Everything that follows an arrival, a timer or a call by the
    /// application. Returns the packets for the network.
    fn drive(&mut self, now: Duration) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
        let mut packets = Vec::new();
        loop {
            while let Some(event) = self.endpoint.poll_event() {
                if let endpoint::Event::Data { peer, data } = event
                    && !self.messages.receive(peer, &data, now)
                {
                    println!("{}: data that is not a message", self.name);
                }
            }
            self.messages.poll(&mut self.endpoint, now);
            packets.extend(std::iter::from_fn(|| self.endpoint.poll_transmit()).map(|t| t.packet));
            let Some(event) = self.messages.poll_event() else { break };
            match event {
                Event::Message(message) => {
                    // Here a chat stores the message under its peer and id.
                    // Only then:
                    self.messages.accept(message.peer, &message.id)?;
                    let text = String::from_utf8_lossy(&message.data);
                    println!("{} got {} bytes: {:.40}", self.name, text.len(), text);
                    if text.ends_with('?') {
                        let reply = "A long reply, word for word. ".repeat(2000);
                        self.messages.send(message.peer, APP, reply.as_bytes())?;
                    }
                }
                Event::Ended { id, outcome, .. } => println!("{}: message {id} ended: {outcome:?}", self.name),
            }
        }
        Ok(packets)
    }
}

/// Pairs two endpoints; the first learns the address of the second. People
/// do this in person, with the codes `Ceremony` gives.
fn pair(second: &Address) -> Result<(PairRecord, PairRecord), Box<dyn Error>> {
    let hint = encode_hints(&[LocalAddress::established_locally(*second)], &LocalNetwork::new());
    let mut offer = Ceremony::start(0, b"").map_err(|e| format!("{e:?}"))?;
    let payload = offer.payload().ok_or("no offer")?.to_vec();
    let (theirs, answer) = Ceremony::respond(&payload, 0, &hint).map_err(|e| format!("{e:?}"))?;
    let ours = offer.complete(answer.payload()).map_err(|e| format!("{e:?}"))?;
    Ok((ours, theirs))
}

fn main() -> Result<(), Box<dyn Error>> {
    let begun = Instant::now();
    let now = || Duration::from_secs(86_400) + begun.elapsed();
    let mut nodes = [Node::new("ann", 4001, now())?, Node::new("bob", 4002, now())?];
    let (ann, bob) = pair(&nodes[1].at)?;
    nodes[0].endpoint.add_pair(PeerId(1), ann, now())?;
    nodes[1].endpoint.add_pair(PeerId(1), bob, now())?;

    let peer = nodes[0].peer;
    nodes[0].messages.send(peer, APP, b"Can you explain it to me?")?;
    // What each has sent and the other has not received yet.
    let mut wires: [VecDeque<Vec<u8>>; 2] = Default::default();
    while begun.elapsed() < Duration::from_secs(20) {
        for i in [0, 1] {
            let source = nodes[1 - i].at;
            wires[i].extend(nodes[i].drive(now())?);
            while let Some(packet) = wires[1 - i].pop_front() {
                nodes[i].endpoint.receive(&packet, Some(source), now());
                wires[i].extend(nodes[i].drive(now())?);
            }
        }
        if nodes.iter().all(|n| n.messages.unfinished(n.peer).is_empty()) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Err("the messages did not finish".into())
}
