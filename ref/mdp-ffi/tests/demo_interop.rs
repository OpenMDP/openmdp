//! A node and `mdp-demo` (built from this worktree's `ref/mdp`) pair
//! through payload files and exchange lines both ways.

mod common;

use common::*;
use mdp_ffi::{Node, Via};

#[test]
fn a_node_and_mdp_demo_interoperate() {
    let Some(ip) = lan_or_skip() else { return };
    let dir = scratch("interop");
    let demo_dir = dir.join("demo");
    let ra = Recorder::new();
    let a = Node::start(config(&dir, "a", Some(ip)), ra.clone()).unwrap();

    let demo_at_a = pair_with_demo(&a, &demo_dir, &dir.join("payloads"), ip, false);
    let mut demo = Demo::run(&demo_dir, false);
    let demo_addr = demo.bound();
    assert!(demo.wait_for("event: ready", WAIT).is_some(), "{}", demo.shown());

    a.send(demo_at_a, "from the node".into()).unwrap();
    let expected = format!("event: delivered peer=1 len=13 hex={}", hex("from the node"));
    assert!(demo.wait_for(&expected, WAIT).is_some(), "demo:\n{}\nnode:\n{}", demo.shown(), ra.shown());

    demo.type_line("from the demo");
    let Some(mdp_ffi::NodeEvent::Delivered { from, via_inferred, .. }) = ra.wait(WAIT, |e| delivered(e, demo_at_a, "from the demo")) else {
        panic!("node:\n{}\ndemo:\n{}", ra.shown(), demo.shown())
    };
    assert_eq!(from, Some(demo_addr));
    assert_eq!(via_inferred, Via::Direct);
    // The line once, over the node's whole run up to a fence (review
    // confirmation 8).
    assert_eq!(copies(&fenced(&a, &ra), demo_at_a, "from the demo"), 1, "{}", ra.shown());

    demo.quit();
    drop(a);
    let _ = std::fs::remove_dir_all(dir);
}
