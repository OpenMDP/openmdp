//! [`Storage`] in the files of one directory, with the standard library
//! only: Windows, Linux, macOS, Android, iOS.
//!
//! | File | Holds |
//! | --- | --- |
//! | `peer-N.sent` | how the last messages to peer `N` ended |
//! | `peer-N.done` | which of the last messages from it were accepted or refused |
//! | `peer-N.out-K` | an unfinished message to it, the `K`th started |
//! | `peer-N.in-ID` | a whole message from it that waits for its application |
//!
//! Each file is replaced as a whole: written under another name, synced and
//! renamed. A change of two files writes first the one that decides, and an
//! interrupted change is finished at the next load. Every file ends in a
//! checksum.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use blake2::{Blake2s256, Digest};
use mdp::endpoint::PeerId;

use crate::REMEMBER;
use crate::storage::{
    Ending, Outcome, Refusal, Storage, StorageError, StoredEnding, StoredOutcome, StoredOutgoing, StoredPeer,
};
use crate::wire::{BODY_MAX, MessageId};

const MAGIC: &[u8; 8] = b"MDPMSG\x00\x01";
const CHECKSUM: usize = 32;
const LOCK: &str = "messages.lock";
const TEMPORARY: &str = ".tmp";
/// No file of this store is larger.
const FILE_MAX: u64 = (BODY_MAX + 1024) as u64;

/// What a file name of this store says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Name {
    Sent,
    Done,
    Out(u64),
    In(MessageId),
}

#[derive(Default)]
struct Lists {
    endings: Vec<StoredEnding>,
    outcomes: Vec<StoredOutcome>,
}

/// Message storage in one directory of its own.
///
/// The text of messages is in these files as it is, not encrypted. On Unix
/// the directory and the files are created for their owner alone. Put it
/// where the platform's backup does not copy it: an old copy put back sends
/// and offers old messages again.
///
/// One [`FileStorage`] at a time may use the directory. A lock enforces it
/// where the standard library has one (not on Android, where the lock of the
/// endpoint's own store keeps a second process out).
///
/// A file that is damaged is left where it is, not used, and named by
/// [`Self::damaged`].
pub struct FileStorage {
    dir: PathBuf,
    _lock: File,
    lists: BTreeMap<PeerId, Lists>,
    damaged: Vec<PathBuf>,
}

impl FileStorage {
    /// Opens the directory, creating it if needed. Fails if another
    /// [`FileStorage`] has it open.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir.as_ref())?;
        let dir = fs::canonicalize(dir)?;
        // The directory's own entry. A sandboxed app cannot open the
        // directory above, and then the platform made it.
        if let Some(above) = dir.parent() {
            let _ = sync_dir(above);
        }
        let lock = private().create(true).truncate(false).open(dir.join(LOCK))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::Error(e)) if e.kind() == io::ErrorKind::Unsupported => {}
            Err(fs::TryLockError::Error(e)) => return Err(e),
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "the message store is in use"));
            }
        }
        Ok(Self { dir, _lock: lock, lists: BTreeMap::new(), damaged: Vec::new() })
    }

    /// The files that could not be read when the layer started.
    pub fn damaged(&self) -> &[PathBuf] {
        &self.damaged
    }

    fn path(&self, peer: PeerId, name: Name) -> PathBuf {
        let n = peer.0;
        self.dir.join(match name {
            Name::Sent => format!("peer-{n}.sent"),
            Name::Done => format!("peer-{n}.done"),
            Name::Out(order) => format!("peer-{n}.out-{order}"),
            Name::In(id) => format!("peer-{n}.in-{id}"),
        })
    }

    fn write(&self, peer: PeerId, name: Name, content: &[u8]) -> io::Result<()> {
        let path = self.path(peer, name);
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(content);
        let checksum = checksum(&path, &bytes);
        bytes.extend_from_slice(&checksum);
        let mut temporary = path.clone().into_os_string();
        temporary.push(TEMPORARY);
        let temporary = PathBuf::from(temporary);
        remove(&temporary)?;
        let written = (|| {
            let mut file = private().create_new(true).open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, &path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written?;
        sync_dir(&self.dir)
    }

    fn write_sent(&self, peer: PeerId, endings: &[StoredEnding]) -> io::Result<()> {
        let mut content = Vec::with_capacity(endings.len() * 25);
        for e in endings {
            content.extend_from_slice(&e.id.0);
            content.extend_from_slice(&e.order.to_be_bytes());
            content.push(match e.ending {
                Ending::Receipt(outcome) => outcome_byte(outcome),
                Ending::Cancelled => 4,
            });
        }
        self.write(peer, Name::Sent, &content)
    }

    fn write_done(&self, peer: PeerId, outcomes: &[StoredOutcome]) -> io::Result<()> {
        let mut content = Vec::with_capacity(outcomes.len() * 18);
        for o in outcomes {
            content.extend_from_slice(&o.id.0);
            content.extend_from_slice(&[outcome_byte(o.outcome), u8::from(o.owed)]);
        }
        self.write(peer, Name::Done, &content)
    }

    /// The files of this store in the directory, in the order of their
    /// names. Files an interrupted write left are removed.
    fn files(&self) -> io::Result<Vec<(PeerId, Name, PathBuf)>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if let Some(target) = name.strip_suffix(TEMPORARY) {
                if parse(target).is_some() {
                    let _ = fs::remove_file(&path);
                }
            } else if let Some((peer, name)) = parse(name) {
                files.push((peer, name, path));
            }
        }
        files.sort_by(|a, b| a.2.cmp(&b.2));
        Ok(files)
    }

    fn load_all(&mut self) -> io::Result<Vec<(PeerId, StoredPeer)>> {
        let mut peers: BTreeMap<PeerId, StoredPeer> = BTreeMap::new();
        self.damaged.clear();
        for (peer, name, path) in self.files()? {
            let stored = peers.entry(peer).or_default();
            let read = read(&path)?.and_then(|content| match name {
                Name::Sent => read_sent(&content).map(|endings| stored.endings = endings),
                Name::Done => read_done(&content).map(|outcomes| stored.outcomes = outcomes),
                Name::Out(order) => content.split_first_chunk().map(|(id, body)| {
                    stored.outgoing.push(StoredOutgoing { id: MessageId(*id), order, body: body.to_vec() });
                }),
                Name::In(id) => {
                    stored.offered.push((id, content));
                    Some(())
                }
            });
            if read.is_none() {
                self.damaged.push(path);
            }
        }
        // What an interrupted change left: the list was written, and the
        // message was not removed yet.
        for (peer, stored) in &mut peers {
            let StoredPeer { outgoing, endings, offered, outcomes } = stored;
            outgoing.retain(|m| {
                let ended = endings.iter().any(|e| e.id == m.id);
                if ended {
                    let _ = remove(&self.path(*peer, Name::Out(m.order)));
                }
                !ended
            });
            offered.retain(|(id, _)| {
                let decided = outcomes.iter().any(|o| o.id == *id);
                if decided {
                    let _ = remove(&self.path(*peer, Name::In(*id)));
                }
                !decided
            });
        }
        self.lists = peers
            .iter()
            .map(|(peer, s)| (*peer, Lists { endings: s.endings.clone(), outcomes: s.outcomes.clone() }))
            .collect();
        Ok(peers.into_iter().collect())
    }
}

impl Storage for FileStorage {
    fn load(&mut self) -> Result<Vec<(PeerId, StoredPeer)>, StorageError> {
        self.load_all().map_err(|_| StorageError)
    }

    fn store_outgoing(&mut self, peer: PeerId, message: &StoredOutgoing) -> Result<(), StorageError> {
        let content = [&message.id.0[..], &message.body].concat();
        self.write(peer, Name::Out(message.order), &content).map_err(|_| StorageError)
    }

    fn end_outgoing(&mut self, peer: PeerId, ending: &StoredEnding) -> Result<(), StorageError> {
        let mut endings = self.lists.get(&peer).map(|l| l.endings.clone()).unwrap_or_default();
        push(&mut endings, *ending);
        self.write_sent(peer, &endings).map_err(|_| StorageError)?;
        self.lists.entry(peer).or_default().endings = endings;
        // If this fails, or a crash comes first, the next load does it.
        let _ = remove(&self.path(peer, Name::Out(ending.order)));
        Ok(())
    }

    fn store_offered(&mut self, peer: PeerId, id: &MessageId, body: &[u8]) -> Result<(), StorageError> {
        self.write(peer, Name::In(*id), body).map_err(|_| StorageError)
    }

    fn store_outcome(
        &mut self,
        peer: PeerId,
        outcome: &StoredOutcome,
        _taken: Option<(&str, &[u8])>,
    ) -> Result<(), StorageError> {
        let mut outcomes = self.lists.get(&peer).map(|l| l.outcomes.clone()).unwrap_or_default();
        push(&mut outcomes, *outcome);
        self.write_done(peer, &outcomes).map_err(|_| StorageError)?;
        self.lists.entry(peer).or_default().outcomes = outcomes;
        let _ = remove(&self.path(peer, Name::In(outcome.id)));
        Ok(())
    }

    fn receipt_made(&mut self, peer: PeerId, id: &MessageId) {
        let outcomes = self.lists.get_mut(&peer).map(|l| &mut l.outcomes);
        if let Some(done) = outcomes.and_then(|all| all.iter_mut().find(|o| o.id == *id)) {
            done.owed = false;
        }
    }

    fn remove_peer(&mut self, peer: PeerId) -> Result<(), StorageError> {
        self.lists.remove(&peer);
        let erase = || {
            for (_, _, path) in self.files()?.into_iter().filter(|(of, ..)| *of == peer) {
                remove(&path)?;
            }
            sync_dir(&self.dir)
        };
        erase().map_err(|_: io::Error| StorageError)
    }
}

fn push<T>(list: &mut Vec<T>, item: T) {
    list.push(item);
    let over = list.len().saturating_sub(REMEMBER);
    list.drain(..over);
}

fn outcome_byte(outcome: Outcome) -> u8 {
    match outcome {
        Outcome::Accepted => 1,
        Outcome::Refused(Refusal::NotWanted) => 2,
        Outcome::Refused(Refusal::TooLarge) => 3,
    }
}

fn read_outcome(byte: u8) -> Option<Outcome> {
    match byte {
        1 => Some(Outcome::Accepted),
        2 => Some(Outcome::Refused(Refusal::NotWanted)),
        3 => Some(Outcome::Refused(Refusal::TooLarge)),
        _ => None,
    }
}

fn read_sent(content: &[u8]) -> Option<Vec<StoredEnding>> {
    let (records, []) = content.as_chunks::<25>() else { return None };
    let read = |r: &[u8; 25]| {
        let ending = if r[24] == 4 { Ending::Cancelled } else { Ending::Receipt(read_outcome(r[24])?) };
        let order = u64::from_be_bytes(r[16..24].try_into().ok()?);
        Some(StoredEnding { id: MessageId(r[..16].try_into().ok()?), order, ending })
    };
    records.iter().map(read).collect()
}

fn read_done(content: &[u8]) -> Option<Vec<StoredOutcome>> {
    let (records, []) = content.as_chunks::<18>() else { return None };
    let read = |r: &[u8; 18]| {
        Some(StoredOutcome { id: MessageId(r[..16].try_into().ok()?), outcome: read_outcome(r[16])?, owed: r[17] != 0 })
    };
    records.iter().map(read).collect()
}

/// The peer and the meaning of a file name, if it is exactly one this store
/// writes.
fn parse(name: &str) -> Option<(PeerId, Name)> {
    let number = |text: &str| text.parse::<u64>().ok().filter(|n| n.to_string() == text);
    let (peer, kind) = name.strip_prefix("peer-")?.split_once('.')?;
    let kind = match kind {
        "sent" => Name::Sent,
        "done" => Name::Done,
        _ => match kind.split_once('-')? {
            ("out", order) => Name::Out(number(order)?),
            ("in", id) => Name::In(MessageId::from_hex(id).filter(|read| read.to_string() == id)?),
            _ => return None,
        },
    };
    Some((PeerId(number(peer)?), kind))
}

/// Over the file's name too, so that one file put in another's place does
/// not pass for it.
fn checksum(path: &Path, bytes: &[u8]) -> [u8; CHECKSUM] {
    let name = path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default();
    let mut hash = Blake2s256::new();
    hash.update((name.len() as u64).to_be_bytes());
    hash.update(name.as_bytes());
    hash.update(bytes);
    hash.finalize().into()
}

/// The content of a file, or `None` if it is not whole.
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(FILE_MAX + 1).read_to_end(&mut bytes)?;
    let Some((content, stored)) = bytes.split_last_chunk::<CHECKSUM>() else { return Ok(None) };
    if checksum(path, content) != *stored {
        return Ok(None);
    }
    Ok(content.strip_prefix(MAGIC).map(<[u8]>::to_vec))
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Options for writing a file that, on Unix, only its owner can read.
fn private() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Windows has no way to sync a directory.
#[cfg(not(unix))]
fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}
