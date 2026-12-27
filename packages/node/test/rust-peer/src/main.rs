//! The Rust side of `rust-peer.test.mjs`: one `mdp_ffi::Node` in a process
//! of its own. `openmdp-rust-peer <directory> <address> <application>`.
//!
//! It reads one command per line and answers each with one line, `ok ...` or
//! `error ...`; events come between them as `event ...`. Data is in hex.

use std::fmt::Write as _;
use std::io::BufRead;
use std::path::Path;
use std::sync::Arc;

use mdp_ffi::{MessageConfig, Node, NodeConfig, NodeError, NodeEvent, NodeListener};

struct Printer;

impl NodeListener for Printer {
    fn on_event(&self, event: NodeEvent) {
        match event {
            NodeEvent::Delivered { peer, data, .. } => println!("event Delivered {peer} {}", hex(&data)),
            NodeEvent::MessageOffered { peer, id, application, data } => {
                println!("event MessageOffered {peer} {id} {application} {}", hex(&data));
            }
            NodeEvent::MessageEnded { peer, id, state } => println!("event MessageEnded {peer} {id} {state:?}"),
            other => println!("event other {}", other.name()),
        }
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex")).collect()
}

fn run(node: &Node, words: &[&str]) -> Result<String, NodeError> {
    let peer = |text: &str| text.parse::<u64>().expect("a peer");
    Ok(match words {
        ["offer"] => node.pairing_start()?.text,
        ["respond", text] => {
            let result = node.pairing_respond_text((*text).into())?;
            format!("{} {}", result.peer, result.answer.expect("an answer").text)
        }
        ["complete", text] => node.pairing_complete_text((*text).into())?.peer.to_string(),
        ["send", to, data] => node.send_bytes(peer(to), unhex(data))?.to_string(),
        ["message", to, application, data] => node.send_message(peer(to), (*application).into(), unhex(data))?,
        ["accept", from, id] => node.accept_message(peer(from), (*id).into())?.to_string(),
        ["file-out", to, text] => hex(&node.file_out(peer(to), String::from_utf8(unhex(text)).expect("text"))?),
        ["file-in", content] => node.file_in(unhex(content))?.to_string(),
        _ => panic!("unknown command {words:?}"),
    })
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [dir, address, application] = arguments.as_slice() else { panic!("give a directory, an address and an application") };
    let at = |name: &str| Path::new(dir).join(name).to_string_lossy().into_owned();
    let config = NodeConfig {
        store_dir: at("store"),
        store_root: None,
        port_file: at("port"),
        port: None,
        bind_address: Some(address.clone()),
        initiation_timeout_ms: 10_000,
        gate_wait_ms: 10_000,
        store_key: None,
        allow_legacy_v1_introductions: false,
        messages: Some(MessageConfig { dir: at("messages"), applications: vec![application.clone()] }),
    };
    let node = Node::start(config, Arc::new(Printer)).expect("the node starts");
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("a line");
        match run(&node, &line.split(' ').collect::<Vec<_>>()) {
            Ok(answer) => println!("ok {answer}"),
            Err(error) => println!("error {error}"),
        }
    }
    node.stop();
}
