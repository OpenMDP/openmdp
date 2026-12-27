//! A [`Storage`] that keeps each pair in a file of its own.
//!
//! One directory holds everything:
//!
//! | File | Holds |
//! | --- | --- |
//! | `pair-N.state` | The state of the pair with handle `N`, as [`crate::handshake::Pair::to_bytes`] wrote it |
//! | `pair-N.addr` | The address that was most recently current for that pair, encrypted |
//! | `address.key` | The key the `.addr` and `.item` files are encrypted under |
//! | `held-N.item` | Spec 05: held datagram `N`, encrypted, when the endpoint persists held items |
//! | `lock` | Held, with an exclusive lock, while a [`FileStore`] is open |
//!
//! # What this does
//!
//! - **Atomic replace.** A new state is written to a temporary file, which
//!   is flushed and synced, then renamed over the old one; where the
//!   platform allows a directory to be synced, the directory is synced
//!   too. After a crash the file is the old state or the new one, whole.
//! - **Only the latest state.** There is one file per pair and it is the
//!   last state written. A temporary file left by a crash is never read
//!   and is removed when the directory is next opened. Only this store's
//!   own temporary files are removed: any other file in the directory,
//!   whatever its name, is left alone.
//! - **One directory, fixed when opened.** The path is made absolute and
//!   free of links when the store is opened, and every file is named from
//!   that path: a later change of the process's working directory does
//!   not move the writes away from the lock. The directory must not be
//!   moved or replaced while the store is open.
//! - **Durable creation.** On Unix, every time the store is opened, every
//!   directory above it is synced, so the entry naming the store is
//!   durable before the store is used, even if an earlier open created it
//!   and failed to sync; if a directory above cannot be opened to be
//!   synced, the store is not opened. Opened with [`FileStore::open`],
//!   that is every directory up to the top of the filesystem. Opened with
//!   [`FileStore::open_within`], it is every directory from the store's
//!   parent up to and including the root the caller names, and no
//!   directory above that root is opened to be synced. A
//!   removal is durable before it is reported: the directory is synced
//!   after the files are removed.
//! - **For this user alone, where the platform has file modes.** On Unix
//!   the directory is created with mode 0700 and every file this store
//!   creates is created with mode 0600. A directory that lets the group or
//!   others in, or that another user owns, is refused before anything in
//!   it is opened, created or removed. A temporary file is
//!   always created new: a file or link already at its name is removed
//!   first, and if that fails the write fails. The modes of files that
//!   already exist are not changed. On Windows the files take the access
//!   control list of the directory they are in.
//! - **One writer.** The lock keeps a second [`FileStore`] in any process
//!   from opening the directory. It is the lock the standard library's
//!   [`File::try_lock`] takes. On Unix, if `File::try_lock` returns an
//!   error of kind `Unsupported` (as it always does on Android), the store
//!   tries a nonblocking exclusive `flock` on the same file: another holder
//!   there is reported as the directory being in use, and any other `flock`
//!   error is returned unchanged. Every other failure to take the lock is
//!   reported as the directory being in use. Dropping the store closes its
//!   lock file. On Unix the lock lasts until the last descriptor for that
//!   open file description is closed: do not use an inherited store after
//!   `fork`.
//! - **Bounded reads.** No file is read past the largest size it can
//!   have: a state file past 1 MiB, a last address file past 49 bytes or
//!   the key past 33 bytes is not taken for one, and is not read whole.
//! - **A damaged file stops its pair.** The state ends in a hash of itself
//!   and [`crate::endpoint::Endpoint::start`] refuses a pair whose file is
//!   not a whole state. A file that cannot be opened or read is handed
//!   over as an empty state, which is refused the same way; the other
//!   pairs start.
//! - **The last address is not readable in the clear**, lives outside the
//!   pair state, and is erased with the pair: before the state when a pair
//!   is removed, and when the directory is next opened if it was left
//!   without its state. Losing it, or the key, or half writing either,
//!   costs only the address.
//!
//! # What this does not do
//!
//! Spec 03 lets an endpoint keep pair records only where the platform
//! gives it sole ownership of the stored state, storage that cannot be
//! rolled back unnoticed, and a way to make superseded secrets unreadable.
//! An ordinary filesystem gives none of the three in full, and this store
//! does not pretend otherwise:
//!
//! - **No rollback detection.** If the directory is restored from an
//!   earlier copy, by a backup tool, a snapshot or by hand, the endpoint
//!   starts from the old state and reuses sealed counters, which breaks
//!   the encryption of that pair. Nothing here can notice. Keep the
//!   directory out of backups, snapshots and device transfers.
//! - **The lock is advisory.** It stops another [`FileStore`]; it does not
//!   stop another program from reading, copying or changing the files.
//! - **Superseded states are not erased.** A replaced file's blocks stay
//!   on the medium until the filesystem reuses them, and journals,
//!   snapshots and flash translation layers may keep them longer. The pair
//!   state is not encrypted: anyone who can read the directory has the
//!   pair secret and every key in the state. Use a directory only this
//!   user can read, on an encrypted volume.
//! - **The address key sits beside what it protects.** Encrypting the last
//!   address keeps it out of a casual reading of the directory and out of
//!   a copy that misses the key file. Against someone who has the whole
//!   directory it protects nothing, unless the volume is encrypted.
//! - **Above a named root, durability is not this store's.** A store
//!   opened with [`FileStore::open_within`] does not sync its root's own
//!   entry, nor any directory above the root. That the root, and the path
//!   to it, survive a crash is the caller's or the platform's to ensure:
//!   for example, an app's private directory, which the system created
//!   when the app was installed. If the root's entry is lost after a
//!   crash, the store is lost with it.
//! - **Rename over an existing file** is atomic on POSIX filesystems. On
//!   Windows it is a replacing move, which is not promised to be atomic
//!   across a power failure, and a directory cannot be synced.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::datagram::{aead_open_v2, aead_seal_v2};
use crate::endpoint::{PeerId, Storage, StorageError, StoredPair};
use crate::kdf::{self, KEY_LEN};

const LOCK_FILE: &str = "lock";
const KEY_FILE: &str = "address.key";
const STATE_SUFFIX: &str = ".state";
const ADDRESS_SUFFIX: &str = ".addr";
const TEMPORARY_SUFFIX: &str = ".tmp";
const PAIR_PREFIX: &str = "pair-";
const HELD_PREFIX: &str = "held-";
const HELD_SUFFIX: &str = ".item";
/// Magic prefix and version byte of an encrypted-at-rest pair state file:
/// `MDP2ENC\x01 || nonce (12) || CTX-AEAD(state)`.
const STATE_ENC_MAGIC: &[u8; 8] = b"MDP2ENC\x01";
const LABEL_STORE_ADDRESS: &str = "mdp2 store address";
const LABEL_STORE_STATE: &str = "mdp2 store state";
/// The largest held item file: the nonce, an item of `8 + 16 + 8 + 8`
/// bytes of header and an inner packet of at most 1153 bytes, the tag.
const MAX_HELD_FILE: u64 = (NONCE_LEN + 40 + 1153 + TAG_LEN) as u64;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// No stored pair state is near this size; a larger file is not one.
/// 1 MiB easily holds v2 introduction stages and CTX-AEAD framing.
const MAX_STATE_FILE: u64 = 1 << 20;
/// The two sizes a last address file can have: the nonce, an IPv4 (8
/// bytes) or an IPv6 (20 bytes) address entry, and the tag.
const ADDRESS_FILE_SIZES: [usize; 2] = [NONCE_LEN + 8 + TAG_LEN, NONCE_LEN + 20 + TAG_LEN];

/// Pair storage in one directory. See the module documentation for what it
/// does and does not guarantee.
#[derive(Debug)]
pub struct FileStore {
    dir: PathBuf,
    /// Holds the exclusive lock for as long as the store exists.
    _lock: File,
    /// Optional caller-supplied master key (e.g. Android Keystore / iOS
    /// Keychain / OS vault). When `Some`, no key file is written to disk and
    /// plaintext state files are refused.
    master_key: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl FileStore {
    /// Opens the directory, creating it if needed, and takes its lock.
    /// Fails if another [`FileStore`] holds the directory. Temporary files
    /// this store left by an interrupted write are removed, and so is a
    /// last address file whose pair has no state file; no other file is
    /// touched.
    ///
    /// Pair state files written by this store are encrypted with a key derived
    /// from `address.key` via HKDF-BLAKE2b-512 (`mdp2 store state`), and legacy
    /// plaintext state files are still loaded seamlessly. For stronger
    /// at-rest protection where the key never touches the store directory,
    /// prefer [`Self::open_encrypted`] or [`Self::open_within_encrypted`].
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let requested = absolute_path(dir.as_ref())?;
        Self::open_resolved(&requested, None, None)
    }

    /// Opens the directory encrypted under a caller-supplied 32-byte master
    /// key (for example from an OS keystore or keychain). No `address.key`
    /// file is ever read or written on disk, and unencrypted state files are
    /// refused.
    pub fn open_encrypted(dir: impl AsRef<Path>, key: [u8; KEY_LEN]) -> io::Result<Self> {
        let requested = absolute_path(dir.as_ref())?;
        Self::open_resolved(&requested, None, Some(Zeroizing::new(key)))
    }

    /// Opens the directory `dir` as [`Self::open`] does, except that the
    /// directories synced to make it durable stop at `root`: on Unix every
    /// directory from `dir`'s parent up to and including `root` is synced,
    /// and no directory above `root` is opened to be synced. This bounds
    /// the sync of the directories above the store, not what entries
    /// already in the store lead to: the store's own files are opened as
    /// [`Self::open`] opens them. For a platform that gives an application
    /// a private directory of its own and does not let it open the
    /// directories above it, such as an Android or iOS app's sandbox.
    ///
    /// `root` must exist and be a directory. `dir` must lie strictly inside
    /// it once links are resolved; `dir` equal to `root`, or outside it, is
    /// refused before anything is created. Neither path, as given, may
    /// contain a `..` component. `dir` and any directories missing between
    /// `root` and `dir` are created, on Unix with mode 0700; a name on the
    /// way that is a link leading nowhere is refused, not taken for a
    /// missing directory. Each path is made absolute as by
    /// [`std::path::absolute`].
    ///
    /// The durability of `root`'s own entry, and of every directory above
    /// it, is the caller's or the platform's: for example, an app's private
    /// directory, which the system created when the app was installed.
    /// From the start of this call until it returns, no other program may
    /// change what either path, or any part of it, leads to: no entry on
    /// the way from `root` to `dir`, `dir` included, may be created,
    /// removed, moved or replaced, and no link changed.
    pub fn open_within(root: impl AsRef<Path>, dir: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_within_opt(root, dir, None)
    }

    /// Opens `dir` strictly inside `root` (as [`Self::open_within`]) using a
    /// caller-supplied 32-byte master key (as [`Self::open_encrypted`]).
    pub fn open_within_encrypted(
        root: impl AsRef<Path>,
        dir: impl AsRef<Path>,
        key: [u8; KEY_LEN],
    ) -> io::Result<Self> {
        Self::open_within_opt(root, dir, Some(Zeroizing::new(key)))
    }

    fn open_within_opt(
        root: impl AsRef<Path>,
        dir: impl AsRef<Path>,
        master_key: Option<Zeroizing<[u8; KEY_LEN]>>,
    ) -> io::Result<Self> {
        let (root, dir) = (root.as_ref(), dir.as_ref());
        // Refused as given, before the paths are made absolute: on Windows
        // that resolves a `..` from the path alone.
        if has_parent_component(root) || has_parent_component(dir) {
            return Err(parent_refused());
        }
        let root = fs::canonicalize(absolute_path(root)?)?;
        if !fs::metadata(&root)?.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, "the root of the store is not a directory"));
        }
        let requested = absolute_path(dir)?;
        // The deepest part of the path that exists, with its links
        // resolved, followed by the names that do not exist yet. Nothing is
        // created until the whole of it is known to lie inside `root`, and
        // creation starts no higher than `root`.
        let mut existing = requested.as_path();
        let resolved = loop {
            match fs::canonicalize(existing) {
                Ok(resolved) => break resolved,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // Only a name that is not there at all is missing; a
                    // link that leads nowhere is refused, not created through.
                    match fs::symlink_metadata(existing) {
                        Ok(_) => return Err(error),
                        Err(absent) if absent.kind() == io::ErrorKind::NotFound => {}
                        Err(other) => return Err(other),
                    }
                    existing = existing.parent().ok_or(error)?;
                }
                Err(error) => return Err(error),
            }
        };
        if !resolved.starts_with(&root) {
            return Err(outside_root());
        }
        let target = resolved.join(requested.strip_prefix(existing).map_err(|_| outside_root())?);
        if !is_strictly_inside(&target, &root) {
            return Err(outside_root());
        }
        Self::open_resolved(&target, Some(&root), master_key)
    }

    /// Creates, checks, locks and cleans the directory at the absolute path
    /// `requested`; with `root`, syncs no directory above `root` and refuses
    /// a directory that does not resolve to one strictly inside it.
    fn open_resolved(
        requested: &Path,
        root: Option<&Path>,
        master_key: Option<Zeroizing<[u8; KEY_LEN]>>,
    ) -> io::Result<Self> {
        create_private_dir(requested, root)?;
        let dir = fs::canonicalize(requested)?;
        if root.is_some_and(|root| !is_strictly_inside(&dir, root)) {
            return Err(outside_root());
        }
        let lock = lock_file().open(dir.join(LOCK_FILE))?;
        settle_lock(&lock, lock.try_lock())?;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // A last address whose pair has no state file was left by a
            // removal that did not finish. It is removed, so that no later
            // pair stored under the same handle inherits it.
            let orphan = pair_file(&name, ADDRESS_SUFFIX)
                .is_some_and(|peer| !dir.join(format!("{PAIR_PREFIX}{}{STATE_SUFFIX}", peer.0)).exists());
            if is_own_temporary(&name) || orphan {
                let _ = fs::remove_file(entry.path());
            }
        }
        Ok(Self { dir, _lock: lock, master_key })
    }

    /// The directory, as resolved when the store was opened.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The handles of the pairs that have a state file.
    pub fn peers(&self) -> io::Result<Vec<PeerId>> {
        let mut peers = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if let Some(peer) = pair_file(&name, STATE_SUFFIX) {
                peers.push(peer);
            }
        }
        peers.sort();
        Ok(peers)
    }

    fn file(&self, peer: PeerId, suffix: &str) -> PathBuf {
        self.dir.join(format!("{PAIR_PREFIX}{}{suffix}", peer.0))
    }

    /// Replaces `path` with `bytes`: a temporary file created new, written,
    /// flushed and synced, then renamed over it, then the directory synced
    /// where the platform allows. Whatever is already at the temporary
    /// name, a file or a link, is removed first and never written through;
    /// if it cannot be removed, nothing is written. A failed directory sync
    /// after the rename is reported as a failure: the write may or may not
    /// have become durable, and the caller treats it as not done.
    fn replace(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(TEMPORARY_SUFFIX);
        let temporary = PathBuf::from(temporary);
        let mut file = match new_private_file().open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                fs::remove_file(&temporary)?;
                new_private_file().open(&temporary)?
            }
            Err(error) => return Err(error),
        };
        let written = (|| {
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temporary, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        written?;
        self.sync_dir()
    }

    #[cfg(unix)]
    fn sync_dir(&self) -> io::Result<()> {
        File::open(&self.dir)?.sync_all()
    }

    /// Windows has no way to sync a directory.
    #[cfg(not(unix))]
    fn sync_dir(&self) -> io::Result<()> {
        Ok(())
    }

    /// Removes a refused pair's files (`.addr` and `.state`) durably from the
    /// store directory.
    pub fn remove_refused_pair(&mut self, peer: PeerId) -> io::Result<()> {
        for suffix in [ADDRESS_SUFFIX, STATE_SUFFIX] {
            remove_if_present(&self.file(peer, suffix))?;
        }
        self.sync_dir()
    }

    /// Derives a 32-byte subkey using HKDF-BLAKE2b-512.
    fn derive_subkey(root: &[u8; KEY_LEN], label: &str) -> Zeroizing<[u8; KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        kdf::kdf2(&root[..], label, b"", &mut out[..]);
        out
    }

    /// Reads the existing address/held encryption key without creating one.
    fn existing_addr_key(&self) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(master) = &self.master_key {
            return Some(Self::derive_subkey(master, LABEL_STORE_ADDRESS));
        }
        let stored = read_at_most(&self.dir.join(KEY_FILE), KEY_LEN as u64 + 1)?;
        if stored.len() != KEY_LEN {
            return None;
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&stored);
        Some(key)
    }

    /// The key the last addresses and held items are encrypted under, created
    /// on first use when no master key was supplied.
    fn address_key(&self) -> io::Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(master) = &self.master_key {
            return Ok(Self::derive_subkey(master, LABEL_STORE_ADDRESS));
        }
        let path = self.dir.join(KEY_FILE);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if let Some(stored) = read_at_most(&path, KEY_LEN as u64 + 1).filter(|stored| stored.len() == KEY_LEN) {
            key.copy_from_slice(&stored);
            return Ok(key);
        }
        getrandom::getrandom(&mut key[..]).map_err(|_| io::Error::other("the random generator failed"))?;
        self.replace(&path, &key[..])?;
        Ok(key)
    }

    /// Reads the existing state encryption key without creating `address.key`.
    fn existing_state_key(&self) -> Option<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(master) = &self.master_key {
            return Some(Self::derive_subkey(master, LABEL_STORE_STATE));
        }
        let stored = read_at_most(&self.dir.join(KEY_FILE), KEY_LEN as u64 + 1)?;
        if stored.len() != KEY_LEN {
            return None;
        }
        let mut root = Zeroizing::new([0u8; KEY_LEN]);
        root.copy_from_slice(&stored);
        Some(Self::derive_subkey(&root, LABEL_STORE_STATE))
    }

    /// The state encryption key, creating `address.key` on first use when no
    /// master key was supplied.
    fn state_key(&self) -> io::Result<Zeroizing<[u8; KEY_LEN]>> {
        if let Some(master) = &self.master_key {
            return Ok(Self::derive_subkey(master, LABEL_STORE_STATE));
        }
        let root = self.address_key()?;
        Ok(Self::derive_subkey(&root, LABEL_STORE_STATE))
    }

    /// Associated data binding an encrypted `pair-N.state` file to its peer handle.
    fn state_aad(peer: PeerId) -> [u8; 18] {
        let mut aad = [0u8; 18];
        aad[..10].copy_from_slice(b"pair-state");
        aad[10..].copy_from_slice(&peer.0.to_be_bytes());
        aad
    }

    /// True if no `.state`, `.addr`, or `.item` files remain in `self.dir`.
    fn is_empty_of_records(&self) -> io::Result<bool> {
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if pair_file(&name, STATE_SUFFIX).is_some()
                || pair_file(&name, ADDRESS_SUFFIX).is_some()
                || held_file_number(&name).is_some()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Rotates `address.key` to a fresh random 32-byte key.
    fn rotate_address_key(&self) -> io::Result<()> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(&mut key[..]).map_err(|_| io::Error::other("the random generator failed"))?;
        self.replace(&self.dir.join(KEY_FILE), &key[..])
    }

    fn held_file(&self, order: u64) -> PathBuf {
        self.dir.join(format!("{HELD_PREFIX}{order}{HELD_SUFFIX}"))
    }

    /// The associated data of held item `order`: it cannot be moved to
    /// another number, nor taken for an address.
    fn held_aad(order: u64) -> [u8; 12] {
        let mut aad = [0u8; 12];
        aad[..4].copy_from_slice(b"held");
        aad[4..].copy_from_slice(&order.to_be_bytes());
        aad
    }

    fn encrypt_address(&self, peer: PeerId, entry: &[u8]) -> io::Result<Vec<u8>> {
        self.encrypt(entry, &peer.0.to_be_bytes())
    }

    fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
        let key = self.address_key()?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| io::Error::other("the random generator failed"))?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .map_err(|_| io::Error::other("the record could not be encrypted"))?;
        Ok([&nonce[..], &sealed].concat())
    }

    /// The last address stored for `peer`, or `None` if there is none or
    /// it cannot be read: a missing file, one of a size no stored address
    /// has, an altered one, or a lost key. Neither file is read past the
    /// largest size it can have.
    fn read_address(&self, peer: PeerId) -> Option<Vec<u8>> {
        let largest = ADDRESS_FILE_SIZES[1] as u64;
        let stored = read_at_most(&self.file(peer, ADDRESS_SUFFIX), largest + 1)?;
        if !ADDRESS_FILE_SIZES.contains(&stored.len()) {
            return None;
        }
        let key = self.existing_addr_key()?;
        let (nonce, sealed) = stored.split_at(NONCE_LEN);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key[..]));
        cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: &peer.0.to_be_bytes() }).ok()
    }
}

/// The number in `name`, if `name` is exactly the name this store gives a
/// held item.
fn held_file_number(name: &str) -> Option<u64> {
    let number = name.strip_prefix(HELD_PREFIX)?.strip_suffix(HELD_SUFFIX)?;
    let order = number.parse::<u64>().ok()?;
    (format!("{HELD_PREFIX}{order}{HELD_SUFFIX}") == name).then_some(order)
}

/// The held items among the files of the directory listing `paths`, read
/// with the address key `key`. An entry the listing could not give is an
/// error, not a file that is not there: a listing that stops part way would
/// otherwise pass for a store without the items it did not reach. An item
/// that cannot be read is handed over empty: the endpoint finds it is not
/// a whole item and erases it.
fn held_records(
    key: Option<&[u8]>,
    paths: impl IntoIterator<Item = io::Result<PathBuf>>,
) -> Result<Vec<crate::endpoint::HeldRecord>, StorageError> {
    let mut items = Vec::new();
    for path in paths {
        let path = path.map_err(|_| StorageError)?;
        let Some(order) = path.file_name().and_then(|name| held_file_number(&name.to_string_lossy())) else { continue };
        let opened = key.and_then(|key| {
            let stored = read_at_most(&path, MAX_HELD_FILE + 1).filter(|s| s.len() as u64 <= MAX_HELD_FILE)?;
            if stored.len() < NONCE_LEN + TAG_LEN {
                return None;
            }
            let (nonce, sealed) = stored.split_at(NONCE_LEN);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
            cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: &FileStore::held_aad(order) }).ok()
        });
        items.push((order, Zeroizing::new(opened.unwrap_or_default())));
    }
    Ok(items)
}

/// The handle in `name`, if `name` is exactly the name this store gives
/// the file of that handle with this suffix: no sign, no leading zero.
fn pair_file(name: &str, suffix: &str) -> Option<PeerId> {
    let number = name.strip_prefix(PAIR_PREFIX)?.strip_suffix(suffix)?;
    let peer = number.parse::<u64>().ok()?;
    (format!("{PAIR_PREFIX}{peer}{suffix}") == name).then_some(PeerId(peer))
}

/// Whether `name` is a temporary file [`FileStore::replace`] writes: the
/// name of one of this store's files followed by the temporary suffix.
fn is_own_temporary(name: &str) -> bool {
    name.strip_suffix(TEMPORARY_SUFFIX).is_some_and(|target| {
        target == KEY_FILE
            || pair_file(target, STATE_SUFFIX).is_some()
            || pair_file(target, ADDRESS_SUFFIX).is_some()
            || held_file_number(target).is_some()
    })
}

/// The bytes of the file at `path`, if it can be read and holds at most
/// `limit` bytes; no more than `limit` bytes are ever read. A caller that
/// needs at most `n` passes `n + 1`, so that a larger file is told apart.
fn read_at_most(path: &Path, limit: u64) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path).and_then(|file| file.take(limit).read_to_end(&mut bytes)).ok()?;
    Some(bytes)
}

/// `path` made absolute against the working directory, and refused if it
/// has a `..` in it.
fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    // A `..` would let creation make a directory inside one the checks
    // then refuse (`state/new/..` creates `state/new` before `state` is
    // checked). It is refused rather than cancelled by hand, which need
    // not keep the meaning of a path through a link.
    if has_parent_component(&absolute) {
        return Err(parent_refused());
    }
    Ok(absolute)
}

fn has_parent_component(path: &Path) -> bool {
    path.components().any(|c| c == std::path::Component::ParentDir)
}

fn parent_refused() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "store path must not contain '..'")
}

fn outside_root() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "the store directory must lie strictly inside its root")
}

/// Whether `path` lies below `root` and is not `root` itself, comparing
/// whole components. Both are taken as given: resolve links first.
fn is_strictly_inside(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

/// The directories synced to make the entry of the directory at `resolved`
/// durable: every directory above it, nearest first, up to and including
/// `root` when there is one, else up to the top of the filesystem. Nothing
/// above `root` is ever in the list. Unix only: elsewhere no directory is
/// synced.
#[cfg(any(unix, test))]
fn directories_to_sync<'a>(resolved: &'a Path, root: Option<&'a Path>) -> impl Iterator<Item = &'a Path> {
    let mut done = false;
    resolved.ancestors().skip(1).take_while(move |above| {
        let take = !done;
        done = done || Some(*above) == root;
        take
    })
}

/// Creates the directory if it is absent. On Unix it is created with mode
/// 0700, as is every directory missing above it, the directories above it
/// are synced ([`directories_to_sync`], up to `root` when there is one) so
/// that its entry is durable, and a directory that gives the group or
/// others any access, or that another user owns, is refused, whoever
/// created it. With `root`, a directory that does not resolve to one
/// strictly inside `root` is refused before anything is opened above it.
fn create_private_dir(dir: &Path, root: Option<&Path>) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let resolved = fs::canonicalize(dir)?;
        if root.is_some_and(|root| !is_strictly_inside(&resolved, root)) {
            return Err(outside_root());
        }
        // Every directory above the store, up to its root if it has one, is
        // synced on every open, whether this open created anything or not:
        // an entry created by an earlier open whose sync failed, or by a
        // process that died, is made durable before the store is used. A
        // directory in that list that cannot be opened to be synced makes
        // the open fail: nothing then shows that the store's own entry is
        // durable. Above the root, durability is the caller's.
        for above in directories_to_sync(&resolved, root) {
            File::open(above)?.sync_all()?;
        }
        // The directory itself is only looked at, never written into,
        // before it is known to be this user's alone.
        let metadata = fs::metadata(dir)?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the directory can be reached by other users; make it mode 0700",
            ));
        }
        if metadata.uid() != effective_uid() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the directory belongs to another user"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // Nothing is synced here; the caller checks the resolved directory
        // against `root` before using it.
        let _ = root;
        fs::create_dir_all(dir)
    }
}

/// On Unix, the effective user of this process, from the system. No file
/// is created to learn it.
#[cfg(unix)]
#[allow(unsafe_code)]
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, touches no memory of the
    // caller's and cannot fail (POSIX: "shall always be successful").
    unsafe { libc::geteuid() }
}

fn in_use() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, "the directory is in use by another endpoint")
}

/// What became of the attempt to lock the open lock file `file` with the
/// standard library's [`File::try_lock`]. Taken: done. On Unix, if it
/// returned an error of kind `Unsupported` (as it always does on Android),
/// a nonblocking exclusive `flock` is tried on the same file: another
/// holder there is reported as the directory being in use, and any other
/// `flock` error is returned unchanged. All other failures are reported as
/// the directory being in use, as they always were.
#[cfg_attr(not(unix), allow(unused_variables))]
fn settle_lock(file: &File, attempt: Result<(), fs::TryLockError>) -> io::Result<()> {
    match attempt {
        Ok(()) => Ok(()),
        #[cfg(unix)]
        Err(fs::TryLockError::Error(error)) if error.kind() == io::ErrorKind::Unsupported => flock_exclusive(file),
        Err(_) => Err(in_use()),
    }
}

/// Takes an exclusive `flock` on `file` without waiting: the lock the
/// standard library takes on Linux and the Apple platforms. Like that one,
/// it belongs to this open file, so a second open of the same file, in this
/// process or another, cannot take it, and it is released when the last
/// descriptor for that open file description is closed. Another holder is
/// reported as the directory being in use; any other failure as what it is.
#[cfg(unix)]
#[allow(unsafe_code)]
fn flock_exclusive(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `flock` takes a descriptor and two flags and touches no
    // memory of the caller's; the descriptor is `file`'s, open for the
    // whole call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(());
    }
    Err(flock_failure(io::Error::last_os_error()))
}

/// A failed `flock`: `EWOULDBLOCK` is another holder; anything else is
/// returned as it is.
#[cfg(unix)]
fn flock_failure(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock { in_use() } else { error }
}

/// The options for the lock file: created if absent, and on Unix created
/// with mode 0600.
fn lock_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
}

/// The options for a temporary file: always a new file, never one that
/// exists or a link, and on Unix created with mode 0600.
fn new_private_file() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options
}

impl Storage for FileStore {
    fn load(&mut self) -> Result<Vec<StoredPair>, StorageError> {
        let mut pairs = Vec::new();
        for peer in self.peers().map_err(|_| StorageError)? {
            // A file that cannot be opened or read, or that is larger than
            // any state, stops its pair and no other: an empty state is not
            // a whole one, so the endpoint refuses this pair and starts the
            // rest. A larger file is not read past the limit, and no prefix
            // of it is taken for a state.
            let raw = read_at_most(&self.file(peer, STATE_SUFFIX), MAX_STATE_FILE + 1)
                .filter(|state| state.len() as u64 <= MAX_STATE_FILE);
            let state = match raw {
                Some(bytes) if bytes.starts_with(STATE_ENC_MAGIC) => {
                    let rest = &bytes[STATE_ENC_MAGIC.len()..];
                    if rest.len() < NONCE_LEN + TAG_LEN {
                        Zeroizing::new(Vec::new())
                    } else if let Some(key) = self.existing_state_key() {
                        let (nonce_slice, sealed) = rest.split_at(NONCE_LEN);
                        let nonce: [u8; NONCE_LEN] = nonce_slice.try_into().expect("checked");
                        aead_open_v2(&key, &nonce, &Self::state_aad(peer), sealed)
                            .unwrap_or_else(|| Zeroizing::new(Vec::new()))
                    } else {
                        Zeroizing::new(Vec::new())
                    }
                }
                // Legacy plaintext state files are accepted only when no
                // caller-supplied master key is active.
                Some(bytes) if self.master_key.is_none() => bytes,
                _ => Zeroizing::new(Vec::new()),
            };
            pairs.push(StoredPair { peer, state, last_address: self.read_address(peer) });
        }
        Ok(pairs)
    }

    fn store_pair(&mut self, peer: PeerId, state: &[u8]) -> Result<(), StorageError> {
        let key = self.state_key().map_err(|_| StorageError)?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| StorageError)?;
        let sealed = aead_seal_v2(&key, &nonce, &Self::state_aad(peer), state);
        let mut out = Zeroizing::new(Vec::with_capacity(STATE_ENC_MAGIC.len() + NONCE_LEN + sealed.len()));
        out.extend_from_slice(STATE_ENC_MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        self.replace(&self.file(peer, STATE_SUFFIX), &out).map_err(|_| StorageError)
    }

    fn store_last_address(&mut self, peer: PeerId, entry: Option<&[u8]>) -> Result<(), StorageError> {
        let path = self.file(peer, ADDRESS_SUFFIX);
        match entry {
            Some(entry) => {
                let sealed = self.encrypt_address(peer, entry).map_err(|_| StorageError)?;
                self.replace(&path, &sealed).map_err(|_| StorageError)
            }
            // Erased only once the removal is durable.
            None => {
                remove_if_present(&path).map_err(|_| StorageError)?;
                self.sync_dir().map_err(|_| StorageError)
            }
        }
    }

    /// Every held item file that can be read and opened. One that cannot
    /// costs only that item; the endpoint erases it.
    fn load_held(&mut self) -> Result<Vec<crate::endpoint::HeldRecord>, StorageError> {
        let key = self.existing_addr_key();
        let paths = fs::read_dir(&self.dir).map_err(|_| StorageError)?.map(|entry| entry.map(|e| e.path()));
        held_records(key.as_ref().map(|k| &k[..]), paths)
    }

    fn store_held(&mut self, order: u64, item: Option<&[u8]>) -> Result<(), StorageError> {
        let path = self.held_file(order);
        match item {
            Some(item) => {
                let sealed = self.encrypt(item, &Self::held_aad(order)).map_err(|_| StorageError)?;
                self.replace(&path, &sealed).map_err(|_| StorageError)
            }
            None => {
                remove_if_present(&path).map_err(|_| StorageError)?;
                self.sync_dir().map_err(|_| StorageError)
            }
        }
    }

    fn remove_pair(&mut self, peer: PeerId) -> Result<(), StorageError> {
        // The address first, and the state only if the address is gone: if
        // this stops between the two, what is left is a pair without a last
        // address, never a last address without its pair for a later pair
        // of the same handle to inherit. Erased only once the removals are
        // durable.
        for suffix in [ADDRESS_SUFFIX, STATE_SUFFIX] {
            remove_if_present(&self.file(peer, suffix)).map_err(|_| StorageError)?;
        }
        self.sync_dir().map_err(|_| StorageError)?;
        if self.master_key.is_none() && self.is_empty_of_records().unwrap_or(false) {
            let _ = self.rotate_address_key();
        }
        Ok(())
    }
}

/// Removes the file at `path`. A file that is not there counts as removed.
fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// QA 05/06, second confirmation round, U2 (spec 05, "The holder's
    /// restart"): a directory listing that fails part way, here after a
    /// held item's name and before any other, is not a store that holds
    /// only what the listing reached.
    #[test]
    fn qa0506_c2_u2_a_listing_that_fails_part_way_is_an_error() {
        let item = PathBuf::from(format!("{HELD_PREFIX}7{HELD_SUFFIX}"));
        let listing = vec![Ok(item.clone()), Err(io::Error::other("the listing stopped"))];
        assert!(held_records(None, listing).is_err(), "a listing that failed part way taken for the whole store");
        // A listing that ends normally gives what it listed (an item that
        // cannot be read, empty).
        let records = held_records(None, vec![Ok(item), Ok(PathBuf::from("pair-1.state"))]).unwrap();
        assert_eq!(records.iter().map(|(order, bytes)| (*order, bytes.len())).collect::<Vec<_>>(), [(7, 0)]);
    }

    /// Gap S1: the directories synced for a store. Without a root, every
    /// directory above the store up to the top; with one, from the store's
    /// parent up to and including the root, and nothing above it. Pure, so
    /// it runs on every platform.
    #[test]
    fn s1_directories_to_sync_stop_at_the_root() {
        let store = Path::new("/a/b/c/d");
        let synced = |root: Option<&'static str>| {
            directories_to_sync(store, root.map(Path::new)).map(Path::to_path_buf).collect::<Vec<_>>()
        };
        let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(synced(None), paths(&["/a/b/c", "/a/b", "/a", "/"]));
        assert_eq!(synced(Some("/a/b")), paths(&["/a/b/c", "/a/b"]));
        assert_eq!(synced(Some("/a/b/c")), paths(&["/a/b/c"]));
        assert_eq!(synced(Some("/")), paths(&["/a/b/c", "/a/b", "/a", "/"]));
    }

    /// The lock on Android: an attempt the standard library could not
    /// make, other than for `Unsupported` on Unix, or one that found
    /// another holder, is the directory in use, as it always was. Runs on
    /// every platform; on Windows `Unsupported` is in use too.
    #[test]
    fn lock_a_failed_attempt_is_in_use() {
        let dir = std::env::temp_dir().join(format!("mdp-lock-settle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = lock_file().open(dir.join(LOCK_FILE)).unwrap();
        let mut attempts = vec![
            Err(fs::TryLockError::WouldBlock),
            Err(fs::TryLockError::Error(io::Error::other("some failure"))),
            Err(fs::TryLockError::Error(io::Error::from(io::ErrorKind::PermissionDenied))),
        ];
        if cfg!(not(unix)) {
            attempts.push(Err(fs::TryLockError::Error(io::Error::from(io::ErrorKind::Unsupported))));
        }
        for attempt in attempts {
            let error = settle_lock(&file, attempt).unwrap_err();
            assert_eq!((error.kind(), error.to_string()), (io::ErrorKind::WouldBlock, in_use().to_string()));
        }
        settle_lock(&file, Ok(())).unwrap();
        drop(file);
        let _ = fs::remove_dir_all(dir);
    }

    /// The lock on Android, exercised on any Unix: when the standard
    /// library reports `Unsupported`, the lock is taken with `flock`. A
    /// second open of the file cannot take it while the first holds it, and
    /// closing the first releases it. On Linux and the Apple platforms,
    /// where the standard library takes the lock itself, each lock also
    /// refuses the other (not checked on Android, where it cannot take it).
    #[cfg(unix)]
    #[test]
    fn lock_unsupported_falls_back_to_flock() {
        let unsupported = || Err(fs::TryLockError::Error(io::Error::from(io::ErrorKind::Unsupported)));
        let dir = std::env::temp_dir().join(format!("mdp-lock-flock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let open = || lock_file().open(dir.join(LOCK_FILE)).unwrap();
        let in_use_kind = |result: io::Result<()>| result.map_err(|e| (e.kind(), e.to_string()));
        let busy = Err((io::ErrorKind::WouldBlock, in_use().to_string()));
        let (first, second) = (open(), open());
        settle_lock(&first, unsupported()).unwrap();
        assert_eq!(in_use_kind(settle_lock(&second, unsupported())), busy, "a second open took the lock");
        #[cfg(not(target_os = "android"))]
        assert!(matches!(second.try_lock(), Err(fs::TryLockError::WouldBlock)), "not the standard library's lock");
        drop(first);
        settle_lock(&second, unsupported()).expect("closing the first did not release the lock");
        let third = open();
        assert_eq!(in_use_kind(settle_lock(&third, unsupported())), busy);
        drop(second);
        // And the other way: the standard library's lock refuses `flock`.
        #[cfg(not(target_os = "android"))]
        {
            third.try_lock().unwrap();
            assert_eq!(in_use_kind(settle_lock(&open(), unsupported())), busy);
        }
        drop(third);
        let _ = fs::remove_dir_all(dir);
    }

    /// A failed `flock`: only `EWOULDBLOCK` is another holder; any other
    /// failure is returned as it is.
    #[cfg(unix)]
    #[test]
    fn lock_flock_failure_other_than_a_holder_is_itself() {
        let held = flock_failure(io::Error::from_raw_os_error(libc::EWOULDBLOCK));
        assert_eq!((held.kind(), held.to_string()), (io::ErrorKind::WouldBlock, in_use().to_string()));
        for errno in [libc::ENOLCK, libc::EBADF, libc::EINTR, libc::ENOSYS] {
            assert_eq!(flock_failure(io::Error::from_raw_os_error(errno)).raw_os_error(), Some(errno));
        }
    }

    /// Gap S1: "strictly inside" compares whole components, and a root is
    /// not inside itself.
    #[test]
    fn s1_strictly_inside_compares_whole_components() {
        let root = Path::new("/data/app");
        assert!(is_strictly_inside(Path::new("/data/app/mdp"), root));
        assert!(is_strictly_inside(Path::new("/data/app/x/mdp"), root));
        assert!(!is_strictly_inside(Path::new("/data/app"), root));
        assert!(!is_strictly_inside(Path::new("/data/apple/mdp"), root));
        assert!(!is_strictly_inside(Path::new("/data"), root));
        assert!(!is_strictly_inside(Path::new("/other/mdp"), root));
    }
}
