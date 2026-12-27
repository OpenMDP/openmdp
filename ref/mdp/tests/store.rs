//! Gap S1:
//! [`FileStore::open_within`], a store whose durable creation stops at a
//! root the caller names.
//!
//! [`FileStore::open`] syncs every directory above the store up to the top
//! of the filesystem and refuses to open if one cannot be opened. Inside an
//! Android or iOS app's sandbox the app cannot open the directories above
//! its own, so that store never opens there. `open_within(root, dir)` syncs
//! from `dir`'s parent up to and including `root` and opens nothing above
//! `root`; everything else is as `open` does it. Owner decision, 2026-12-05.
//!
//! What runs where: the refusals, the round trip and the lock run on every
//! platform. Modes, links, a root reached through a link, "everything up to
//! and including the root is opened to be synced" and "nothing above the
//! root is opened" need Unix; the last two also need a user the system's
//! permission checks apply to (not uid 0), and say so when they cannot
//! tell anything. The pure list of
//! directories synced is checked on every platform by the unit tests in
//! `src/store.rs`.

#![cfg(feature = "udp")]

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use mdp::endpoint::{PeerId, Storage};
use mdp::store::FileStore;

const PEER: PeerId = PeerId(1);
const ADDRESS: [u8; 8] = [1, 6, 10, 0, 0, 1, 0, 9];

/// A fresh, existing directory for one test, to serve as a root.
fn root(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mdp-s1-{}-{name}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The names in `dir`, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

fn refused_as(result: std::io::Result<FileStore>, kind: ErrorKind) {
    match result {
        Ok(store) => panic!("opened {:?}; expected {kind:?}", store.dir()),
        Err(error) => assert_eq!(error.kind(), kind, "{error}"),
    }
}

/// A store opened inside a root is created with any directories missing in
/// between, stores and loads as `open`'s does, reopens, and is the same
/// directory `open` would use.
#[test]
fn s1_open_within_round_trip() {
    let root = root("roundtrip");
    let dir = root.join("a").join("b").join("mdp");
    {
        let mut store = FileStore::open_within(&root, &dir).unwrap();
        assert_eq!(store.dir(), std::fs::canonicalize(&dir).unwrap());
        store.store_pair(PEER, &[7; 40]).unwrap();
        store.store_last_address(PEER, Some(&ADDRESS)).unwrap();
        store.store_held(3, Some(&[9; 60])).unwrap();
    }
    let mut store = FileStore::open_within(&root, &dir).unwrap();
    let pairs = store.load().unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!((pairs[0].peer, &pairs[0].state[..]), (PEER, &[7u8; 40][..]));
    assert_eq!(pairs[0].last_address.as_deref(), Some(&ADDRESS[..]));
    let held = store.load_held().unwrap();
    assert_eq!(held.iter().map(|(n, b)| (*n, b.to_vec())).collect::<Vec<_>>(), [(3, vec![9u8; 60])]);
    store.remove_pair(PEER).unwrap();
    assert!(store.load().unwrap().is_empty());
    drop(store);
    // The same layout as `open`: nothing but the store's own files.
    assert_eq!(listing(&dir), ["address.key", "held-3.item", "lock"]);
    let _ = std::fs::remove_dir_all(root);
}

/// One writer, whichever way the directory is opened.
#[test]
fn s1_open_within_takes_the_same_lock() {
    let root = root("lock");
    let dir = root.join("mdp");
    let first = FileStore::open_within(&root, &dir).unwrap();
    refused_as(FileStore::open_within(&root, &dir), ErrorKind::WouldBlock);
    let plain = FileStore::open(&dir).map(drop);
    drop(first);
    drop(FileStore::open_within(&root, &dir).unwrap());
    // `open` takes the same lock. Where `open` cannot open a store at all
    // (a directory above that cannot be synced, as on a read-only root
    // filesystem), that half proves nothing and is said so.
    match FileStore::open(&dir) {
        Ok(store) => {
            drop(store);
            assert_eq!(plain.expect_err("open while open_within holds the lock").kind(), ErrorKind::WouldBlock);
        }
        Err(error) => eprintln!("s1_open_within_takes_the_same_lock: open cannot open here ({error}); not checked"),
    }
    let _ = std::fs::remove_dir_all(root);
}

/// The store directory must lie strictly inside the root: the root itself
/// (however spelled), a directory above it, a sibling, and a sibling whose
/// name starts with the root's are each refused, and nothing is created,
/// in the root or anywhere else.
#[test]
fn s1_open_within_refuses_a_directory_not_strictly_inside() {
    let base = root("outside");
    let root = base.join("app");
    std::fs::create_dir(&root).unwrap();
    for dir in [
        root.clone(),
        root.join("."),
        base.clone(),
        base.join("other").join("mdp"),
        base.join("app2").join("mdp"),
        base.join("ap"),
    ] {
        refused_as(FileStore::open_within(&root, &dir), ErrorKind::InvalidInput);
    }
    assert_eq!(listing(&base), ["app"], "nothing created beside the root");
    assert!(listing(&root).is_empty(), "nothing created in the root, not even a lock");
    let _ = std::fs::remove_dir_all(base);
}

/// The root must exist and be a directory; otherwise nothing is created.
#[test]
fn s1_open_within_refuses_a_root_that_is_missing_or_not_a_directory() {
    let base = root("missing");
    let missing = base.join("nothere");
    refused_as(FileStore::open_within(&missing, missing.join("mdp")), ErrorKind::NotFound);
    assert!(!missing.exists(), "the root was created");
    let file = base.join("file");
    std::fs::write(&file, b"x").unwrap();
    refused_as(FileStore::open_within(&file, file.join("mdp")), ErrorKind::NotADirectory);
    assert_eq!(std::fs::read(&file).unwrap(), b"x");
    assert_eq!(listing(&base), ["file"]);
    let _ = std::fs::remove_dir_all(base);
}

/// A `..` in either path, as given, is refused on every platform (QA A1:
/// before the path is made absolute, which on Windows would resolve it),
/// and nothing is created.
#[test]
fn s1_open_within_a_path_with_dot_dot_creates_nothing() {
    let root = root("dotdot");
    refused_as(FileStore::open_within(&root, root.join("new").join("..")), ErrorKind::InvalidInput);
    refused_as(FileStore::open_within(&root, root.join("new").join("..").join("mdp")), ErrorKind::InvalidInput);
    refused_as(FileStore::open_within(root.join("x").join(".."), root.join("mdp")), ErrorKind::InvalidInput);
    assert!(listing(&root).is_empty(), "nothing created");
    let _ = std::fs::remove_dir_all(root);
}

/// On Unix every directory created between the root and the store, and
/// the store, has mode 0700, and the root's own mode is not changed. An
/// existing store directory that others can reach is refused, as by
/// `open`.
#[cfg(unix)]
#[test]
fn s1_open_within_creates_each_missing_directory_for_this_user_alone() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let root = root("modes");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o751)).unwrap();
    let dir = root.join("a").join("b").join("mdp");
    let mut store = FileStore::open_within(&root, &dir).unwrap();
    store.store_pair(PEER, &[1; 10]).unwrap();
    store.store_last_address(PEER, Some(&ADDRESS)).unwrap();
    for path in [root.join("a"), root.join("a").join("b"), dir.clone()] {
        assert_eq!(mode(&path), 0o700, "{path:?}");
    }
    assert_eq!(mode(&root), 0o751, "the root is the caller's");
    for name in ["lock", "address.key", "pair-1.state"] {
        assert_eq!(mode(&dir.join(name)) & 0o077, 0, "{name}");
    }
    drop(store);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    refused_as(FileStore::open_within(&root, &dir), ErrorKind::PermissionDenied);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(FileStore::open_within(&root, &dir).unwrap());
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_dir_all(root);
}

/// On Unix a link inside the root that leads out of it is resolved before
/// anything is created: the store is refused and nothing is made where the
/// link leads.
#[cfg(unix)]
#[test]
fn s1_open_within_a_link_out_of_the_root_is_refused() {
    let root = root("link");
    let outside = self::root("link-target");
    std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
    refused_as(FileStore::open_within(&root, root.join("escape").join("mdp")), ErrorKind::InvalidInput);
    refused_as(FileStore::open_within(&root, root.join("escape")), ErrorKind::InvalidInput);
    assert!(listing(&outside).is_empty(), "something was created where the link leads");
    // A link that stays inside the root is followed like any path.
    std::fs::create_dir(root.join("real")).unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("inside")).unwrap();
    let store = FileStore::open_within(&root, root.join("inside").join("mdp")).unwrap();
    assert_eq!(store.dir(), std::fs::canonicalize(root.join("real").join("mdp")).unwrap());
    drop(store);
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(outside);
}

/// The fix itself, on Unix: the directory above the root can be passed
/// through but not opened (mode 0100, as `/data` is to an Android app).
/// `open` cannot open a store there, since it must sync that directory;
/// `open_within` opens one, stores, and reopens, because it opens nothing
/// above the root. Where the permission checks do not apply (uid 0) the
/// directory can be opened anyway, and the test says it proved nothing.
#[cfg(unix)]
#[test]
fn s1_open_within_opens_nothing_above_the_root() {
    use std::os::unix::fs::PermissionsExt;
    let above = root("above");
    let root = above.join("app");
    std::fs::create_dir(&root).unwrap();
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o100)).unwrap();
    let meaningful = std::fs::File::open(&above).is_err();
    let within = (|| {
        let mut store = FileStore::open_within(&root, root.join("mdp"))?;
        store.store_pair(PEER, &[4; 10]).map_err(|_| std::io::Error::other("store_pair"))?;
        drop(store);
        let mut store = FileStore::open_within(&root, root.join("mdp"))?;
        Ok::<_, std::io::Error>(store.load().map_err(|_| std::io::Error::other("load"))?.len())
    })();
    let plain = FileStore::open(root.join("plain")).map(drop);
    std::fs::set_permissions(&above, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _ = std::fs::remove_dir_all(&above);
    assert_eq!(within.expect("open_within opened something above its root"), 1);
    if meaningful {
        assert_eq!(plain.expect_err("open synced a directory it cannot open").kind(), ErrorKind::PermissionDenied);
    } else {
        eprintln!("s1_open_within_opens_nothing_above_the_root: running as a user the mode does not stop; nothing proved");
    }
}

/// The root may be reached through a link, as an Android app's own
/// directory is (`/data/user/0` is a link to `/data/data`), inside a
/// directory that can be passed through but not opened, as `/data` is.
#[cfg(unix)]
#[test]
fn s1_open_within_a_root_reached_through_a_link() {
    use std::os::unix::fs::PermissionsExt;
    let real = root("link-root-real");
    let links = self::root("link-root-links");
    std::os::unix::fs::symlink(&real, links.join("user0")).unwrap();
    let root = links.join("user0");
    std::fs::set_permissions(&links, std::fs::Permissions::from_mode(0o100)).unwrap();
    let opened = FileStore::open_within(&root, root.join("mdp")).map(|store| store.dir().to_path_buf());
    let equal = FileStore::open_within(&root, &real).map(drop);
    std::fs::set_permissions(&links, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(opened.unwrap(), std::fs::canonicalize(real.join("mdp")).unwrap());
    assert_eq!(equal.expect_err("the root itself, spelled through the link").kind(), ErrorKind::InvalidInput);
    let _ = std::fs::remove_dir_all(links);
    let _ = std::fs::remove_dir_all(real);
}

/// Every directory from the store's parent up to and including the root
/// is opened to be synced: the root, or a directory between it and the
/// store, that cannot be opened (no read permission) makes the open fail.
/// This shows each is opened; that each opened directory is then synced,
/// and a failed sync fails the open, is by review (QA A6): a test cannot
/// make a sync fail.
#[cfg(unix)]
#[test]
fn s1_open_within_requires_openable_ancestors_through_root() {
    use std::os::unix::fs::PermissionsExt;
    let set = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let root = root("sync-up-to-root");
    std::fs::create_dir(root.join("mid")).unwrap();
    set(&root, 0o300);
    let meaningful = std::fs::File::open(&root).is_err();
    // Two levels down, so that the directory that cannot be opened is not
    // the store's own parent.
    let at_root = FileStore::open_within(&root, root.join("a").join("mdp")).map(drop);
    set(&root, 0o700);
    set(&root.join("mid"), 0o300);
    let at_mid = FileStore::open_within(&root, root.join("mid").join("b").join("mdp")).map(drop);
    set(&root.join("mid"), 0o700);
    let _ = std::fs::remove_dir_all(&root);
    if meaningful {
        assert_eq!(at_root.expect_err("the root was not opened").kind(), ErrorKind::PermissionDenied);
        assert_eq!(at_mid.expect_err("the intermediate directory was not opened").kind(), ErrorKind::PermissionDenied);
    } else {
        eprintln!("s1_open_within_requires_openable_ancestors_through_root: permission checks do not apply; nothing proved");
    }
}

/// QA O5: a dangling link inside the root that points out of it creates
/// nothing where it points.
#[cfg(unix)]
#[test]
fn s1_open_within_a_dangling_link_out_of_the_root_creates_nothing() {
    let root = root("dangling");
    let outside = self::root("dangling-target");
    std::os::unix::fs::symlink(outside.join("new"), root.join("escape")).unwrap();
    // QA A2: a link that leads nowhere is refused as such, not taken for
    // a missing directory and created through.
    refused_as(FileStore::open_within(&root, root.join("escape").join("mdp")), ErrorKind::NotFound);
    refused_as(FileStore::open_within(&root, root.join("escape")), ErrorKind::NotFound);
    assert!(listing(&outside).is_empty(), "something was created where the link leads");
    let _ = std::fs::remove_dir_all(root);
    let _ = std::fs::remove_dir_all(outside);
}

#[test]
fn encrypted_store_round_trip_wrong_key_and_tamper() {
    let root = root("encrypted");
    let dir = root.join("mdp");
    let key = [0x42u8; 32];
    let wrong_key = [0x43u8; 32];
    {
        let mut store = FileStore::open_within_encrypted(&root, &dir, key).unwrap();
        store.store_pair(PEER, b"secret-pair-state").unwrap();
        store.store_last_address(PEER, Some(&ADDRESS)).unwrap();
        store.store_held(1, Some(b"held-item")).unwrap();
    }
    // No key file on disk when master key is caller-supplied.
    assert_eq!(listing(&dir), ["held-1.item", "lock", "pair-1.addr", "pair-1.state"]);
    let raw_state = std::fs::read(dir.join("pair-1.state")).unwrap();
    assert!(raw_state.starts_with(b"MDP2ENC\x01"));
    assert!(!raw_state.windows(17).any(|w| w == b"secret-pair-state"));

    // Correct key decrypts everything.
    {
        let mut store = FileStore::open_within_encrypted(&root, &dir, key).unwrap();
        let pairs = store.load().unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].state.as_slice(), b"secret-pair-state");
        assert_eq!(pairs[0].last_address.as_deref(), Some(&ADDRESS[..]));
        assert_eq!(store.load_held().unwrap()[0].1.as_slice(), b"held-item");
    }
    // Wrong key yields empty state (refused by Endpoint) and no address.
    {
        let mut store = FileStore::open_within_encrypted(&root, &dir, wrong_key).unwrap();
        let pairs = store.load().unwrap();
        assert_eq!(pairs.len(), 1);
        assert!(pairs[0].state.is_empty());
        assert!(pairs[0].last_address.is_none());
    }
    // Swapping pair-1.state to pair-2.state fails AAD check.
    std::fs::copy(dir.join("pair-1.state"), dir.join("pair-2.state")).unwrap();
    {
        let mut store = FileStore::open_within_encrypted(&root, &dir, key).unwrap();
        let pairs = store.load().unwrap();
        let p2 = pairs.iter().find(|p| p.peer == PeerId(2)).unwrap();
        assert!(p2.state.is_empty());
        store.remove_refused_pair(PeerId(2)).unwrap();
    }
    assert!(!dir.join("pair-2.state").exists());
    // Tampering with ciphertext fails CTX tag check.
    let mut tampered = raw_state;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    std::fs::write(dir.join("pair-1.state"), tampered).unwrap();
    {
        let mut store = FileStore::open_within_encrypted(&root, &dir, key).unwrap();
        assert!(store.load().unwrap()[0].state.is_empty());
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn open_upgrades_legacy_plaintext_and_rotates_key_when_empty() {
    let root = root("legacy-upgrade");
    let dir = root.join("mdp");
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(dir.join("pair-1.state"), b"legacy-plaintext-state").unwrap();
    {
        let mut store = FileStore::open_within(&root, &dir).unwrap();
        let pairs = store.load().unwrap();
        assert_eq!(pairs[0].state.as_slice(), b"legacy-plaintext-state");
        // Re-storing encrypts it at rest.
        store.store_pair(PEER, b"upgraded-state").unwrap();
        let on_disk = std::fs::read(dir.join("pair-1.state")).unwrap();
        assert!(on_disk.starts_with(b"MDP2ENC\x01"));
        let key_before = std::fs::read(dir.join("address.key")).unwrap();
        store.remove_pair(PEER).unwrap();
        let key_after = std::fs::read(dir.join("address.key")).unwrap();
        assert_ne!(key_before, key_after, "address.key rotated once store became empty");
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn open_encrypted_refuses_plaintext_state() {
    let root = root("refuse-plaintext");
    let dir = root.join("mdp");
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(dir.join("pair-1.state"), b"plaintext").unwrap();
    let mut store = FileStore::open_within_encrypted(&root, &dir, [0x55; 32]).unwrap();
    assert!(store.load().unwrap()[0].state.is_empty());
    let _ = std::fs::remove_dir_all(root);
}
