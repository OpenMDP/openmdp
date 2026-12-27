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
