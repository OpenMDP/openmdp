//! [`FileStorage`]: what is on disk after a restart, an interrupted change
//! and damage.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mdp_messages::wire::{self, MessageId, Status};
use mdp_messages::{Ending, Event, FileStorage, Messages, Options, Outcome, PeerId, State};

const APP: &str = "com.example.chat";
const P: PeerId = PeerId(3);

fn dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("files-{name}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn start(dir: &Path) -> Messages<FileStorage> {
    Messages::start(FileStorage::open(dir).unwrap(), Options::new(APP), Duration::ZERO).unwrap()
}

fn arrives(layer: &mut Messages<FileStorage>, id: MessageId, data: &[u8]) {
    let body = wire::body(APP, data).unwrap();
    for part in 0..wire::parts_of(body.len()) {
        layer.receive(P, &wire::part(&id, &body, part).unwrap(), Duration::ZERO);
    }
}

/// The files, but for the lock.
fn files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let names = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
    names.filter(|n| !n.ends_with(".lock")).map(|n| (n.clone(), fs::read(dir.join(&n)).unwrap())).collect()
}

fn put(dir: &Path, files: &BTreeMap<String, Vec<u8>>) {
    for name in self::files(dir).keys() {
        fs::remove_file(dir.join(name)).unwrap();
    }
    for (name, bytes) in files {
        fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
fn everything_survives_a_restart() {
    let dir = dir("restart");
    let mut layer = start(&dir);
    let long = vec![7; 281_000];
    let waiting = layer.send(P, APP, &long).unwrap();
    let ended = layer.send(P, APP, b"b").unwrap();
    let cancelled = layer.send(P, APP, b"c").unwrap();
    layer.receive(P, &wire::receipt(&ended, Status::Refused(2)), Duration::ZERO);
    layer.cancel(P, &cancelled).unwrap();
    let (undecided, taken) = (MessageId([1; 16]), MessageId([2; 16]));
    arrives(&mut layer, undecided, &long);
    arrives(&mut layer, taken, b"taken");
    layer.accept(P, &taken).unwrap();
    let states = [waiting, ended, cancelled].map(|id| layer.state(P, &id));
    assert_eq!(states[0], Some(State::Waiting));
    assert_eq!(states[2], Some(State::Ended(Ending::Cancelled)));
    drop(layer);

    let mut layer = start(&dir);
    assert_eq!([waiting, ended, cancelled].map(|id| layer.state(P, &id)), states);
    assert_eq!(layer.unfinished(P), [waiting]);
    assert_eq!(layer.peers(), [P]);
    let Some(Event::Message(message)) = layer.poll_event() else { panic!("not offered") };
    assert!(message.id == undecided && message.data == long && message.application == APP);
    arrives(&mut layer, taken, b"taken");
    assert_eq!(layer.poll_event(), None, "taken before");
    assert!(layer.storage().damaged().is_empty());
    assert_eq!(files(&dir).len(), 4, "one message each way, and the two lists");
    layer.remove_peer(P).unwrap();
    assert!(files(&dir).is_empty());
}

#[test]
fn one_program_at_a_time() {
    let dir = dir("lock");
    let first = FileStorage::open(&dir).unwrap();
    assert!(FileStorage::open(&dir).is_err());
    drop(first);
    assert!(FileStorage::open(&dir).is_ok());
}

/// A change of two files stopped between them, and one stopped in the
/// middle of a write.
#[test]
fn an_interrupted_change_is_finished() {
    let dir = dir("interrupted");
    let mut layer = start(&dir);
    let sent = layer.send(P, APP, b"mine").unwrap();
    let id = MessageId([1; 16]);
    arrives(&mut layer, id, b"theirs");
    let before = files(&dir);
    layer.receive(P, &wire::receipt(&sent, Status::Accepted), Duration::ZERO);
    layer.accept(P, &id).unwrap();
    drop(layer);
    let mut between = files(&dir);
    assert_eq!((before.len(), between.len()), (2, 2));
    between.extend(before.clone());
    put(&dir, &between);
    let mut layer = start(&dir);
    assert_eq!(layer.state(P, &sent), Some(State::Ended(Ending::Receipt(Outcome::Accepted))));
    assert_eq!(layer.poll_event(), None);
    assert_eq!(files(&dir).len(), 2, "the messages are gone now");
    drop(layer);

    let mut torn = before.clone();
    torn.insert("peer-3.sent.tmp".into(), vec![1, 2, 3]);
    torn.insert("notes.tmp".into(), b"not ours".to_vec());
    put(&dir, &torn);
    let mut layer = start(&dir);
    assert_eq!(layer.state(P, &sent), Some(State::Waiting));
    assert!(matches!(layer.poll_event(), Some(Event::Message(_))));
    let left = files(&dir);
    assert!(!left.contains_key("peer-3.sent.tmp") && left.contains_key("notes.tmp"));
}

/// Damage is noticed: no altered text is sent or offered, and what is whole
/// still works.
#[test]
fn damaged_files() {
    let dir = dir("damaged");
    let mut layer = start(&dir);
    let sent = layer.send(P, APP, b"mine").unwrap();
    let ended = layer.send(P, APP, b"ended").unwrap();
    layer.receive(P, &wire::receipt(&ended, Status::Accepted), Duration::ZERO);
    arrives(&mut layer, MessageId([1; 16]), b"theirs");
    arrives(&mut layer, MessageId([2; 16]), b"taken");
    layer.accept(P, &MessageId([2; 16])).unwrap();
    drop(layer);
    let whole = files(&dir);
    assert_eq!(whole.len(), 4);
    for (name, bytes) in &whole {
        for change in 0..4 {
            let mut bad = bytes.clone();
            match change {
                0 => bad.clear(),
                1 => bad.truncate(bytes.len() / 2),
                2 => bad[9] ^= 1,
                _ => bad.push(0),
            }
            let mut all = whole.clone();
            all.insert(name.clone(), bad);
            put(&dir, &all);
            let mut layer = start(&dir);
            let damaged: Vec<_> = layer.storage().damaged().iter().map(|p| p.file_name().unwrap().to_owned()).collect();
            assert_eq!(damaged, [name.as_str()]);
            assert_eq!(layer.state(P, &sent).is_some(), !name.contains("out"));
            assert_eq!(layer.poll_event().is_some(), !name.contains("in-"));
            layer.send(P, APP, b"another").unwrap();
        }
    }
    // A file under another's name is not that one's.
    let mut all = whole.clone();
    let theirs = whole.iter().find(|(n, _)| n.contains("in-")).unwrap().1.clone();
    all.insert(format!("peer-3.in-{}", MessageId([9; 16])), theirs);
    put(&dir, &all);
    assert_eq!(start(&dir).storage().damaged().len(), 1);
}
