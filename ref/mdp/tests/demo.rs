//! The `mdp-demo` binary, run as a person would run it.
//!
//! Only what can be seen from outside without a second machine: the
//! address the demo binds (spec 06, UDP rule 4). The protocol itself is
//! tested through the library, in the other files of this directory.

#![cfg(feature = "udp")]

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

/// A fresh directory for one test, as an absolute path: a demo run in
/// another directory must still find it (review C16).
fn directory(name: &str) -> PathBuf {
    let dir = std::env::current_dir().unwrap().join(std::env::temp_dir()).join(format!("mdp-demo-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Runs the demo with nothing on standard input (it ends at once) and
/// waits for it to end, no longer than `demo_with_in` waits (review C19).
fn demo<S: AsRef<std::ffi::OsStr>>(arguments: &[S]) -> Output {
    demo_with(arguments, "")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Spec 06, UDP rule 4: the demo has no default address, since the only
/// one there could be is the wildcard, from which a reply can leave by
/// another address than the one the peer's packet arrived at. With no
/// address given and none remembered it does not start, binds nothing and
/// stores nothing; a remembered address is enough afterwards; and a
/// wildcard address is refused even when it is named.
#[test]
fn the_demo_binds_no_address_it_was_not_given() {
    let dir = directory("bind");
    let path = dir.to_str().unwrap();
    for command in ["pair", "run"] {
        let output = demo(&[command, path]);
        assert!(!output.status.success(), "{command} with no address started");
        assert!(text(&output.stderr).contains("--bind"), "{command}: {}", text(&output.stderr));
        assert!(!text(&output.stdout).contains("bound "), "{command} bound a socket: {}", text(&output.stdout));
        assert!(!dir.join("bind").exists() && !dir.join("port").exists());
    }

    // With an address it binds that address, and remembers it.
    let output = demo(&["pair", path, "--bind", "127.0.0.1", "--allow-v1"]);
    let shown = text(&output.stdout);
    assert!(shown.contains("bound 127.0.0.1:"), "{shown}");
    assert!(!shown.contains("wildcard"), "{shown}");
    // Nothing was pasted, so nothing was paired.
    assert!(!output.status.success());
    assert!(reports_no_pair(shown.lines()) && holds_no_pair(&dir), "{shown}");
    assert_eq!(std::fs::read_to_string(dir.join("bind")).unwrap().trim(), "127.0.0.1");
    // The remembered address serves the next start: this one gets as far
    // as finding that there are no pairs.
    let output = demo(&["run", path]);
    assert!(text(&output.stdout).contains("bound 127.0.0.1:"), "{}", text(&output.stdout));
    assert!(text(&output.stderr).contains("no pairs here yet"), "{}", text(&output.stderr));

    // A wildcard address is refused even when it is asked for (QA pass 2,
    // R13): nothing is bound and nothing is stored.
    let other = directory("wildcard");
    for wildcard in ["0.0.0.0", "::"] {
        let output = demo(&["run", other.to_str().unwrap(), "--bind", wildcard]);
        assert!(!output.status.success(), "{wildcard} was bound");
        assert!(text(&output.stderr).contains("wildcard"), "{}", text(&output.stderr));
        assert!(!text(&output.stdout).contains("bound "), "{}", text(&output.stdout));
        assert!(!other.join("bind").exists());
    }

    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other);
}

/// The confirmation round's C7, C8 and C9: what the demo finds in its
/// directory. A remembered `bind` file of 1 MiB is not read whole and is
/// not an address; a stored pair under the largest handle makes `pair`
/// refuse rather than overflow; and asked to run without a stored last
/// address, `run` refuses while one it could not erase may still be stored.
#[test]
fn the_demo_is_careful_with_what_its_directory_holds() {
    // A huge remembered address.
    // On Unix the store opens only a directory no other user can reach.
    let made = |dir: &std::path::Path| {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    };
    let dir = directory("huge-bind");
    made(&dir);
    std::fs::write(dir.join("bind"), vec![b'1'; 1 << 20]).unwrap();
    let output = demo(&["run", dir.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("--bind"), "{}", text(&output.stderr));
    let _ = std::fs::remove_dir_all(&dir);

    // The largest handle in use.
    let dir = directory("last-handle");
    made(&dir);
    std::fs::write(dir.join("pair-18446744073709551615.state"), b"not a state").unwrap();
    let output = demo(&["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("no higher peer handle"), "{}", text(&output.stderr));
    assert!(!text(&output.stderr).contains("panicked"));
    let _ = std::fs::remove_dir_all(&dir);

    // A last address that cannot be erased (a directory has its name).
    let dir = directory("unerased");
    made(&dir);
    std::fs::create_dir_all(dir.join("pair-1.addr")).unwrap();
    std::fs::write(dir.join("pair-1.state"), b"not a state").unwrap();
    let output = demo(&["run", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--no-last-address"]);
    assert!(!output.status.success());
    assert!(text(&output.stderr).contains("could not erase"), "{}", text(&output.stderr));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs the demo with `input` on standard input and waits for it to end.
fn demo_with<S: AsRef<std::ffi::OsStr>>(arguments: &[S], input: &str) -> Output {
    demo_with_in(arguments, input, std::path::Path::new("."))
}

/// As `demo_with`, run in `cwd`. A typed command's words are split at
/// whitespace, so a file it names is a one-word name relative to `cwd`,
/// never a path that may hold a space (review C15). A demo that has not
/// ended 30 seconds after its input ended is killed, and the test fails.
fn demo_with_in<S: AsRef<std::ffi::OsStr>>(arguments: &[S], input: &str, cwd: &std::path::Path) -> Output {
    use std::io::{Read, Write};
    let mut child = Command::new(env!("CARGO_BIN_EXE_mdp-demo"))
        .current_dir(cwd)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the demo runs");
    // A demo that ended early has no reader for its input: what it wrote
    // says why.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let read = |mut from: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let _ = from.read_to_end(&mut all);
            all
        })
    };
    let (stdout, stderr) = (read(Box::new(child.stdout.take().unwrap())), read(Box::new(child.stderr.take().unwrap())));
    let on_time = ended(&mut child, std::time::Duration::from_secs(30)).is_some();
    let _ = child.kill();
    let output = Output { status: child.wait().unwrap(), stdout: stdout.join().unwrap(), stderr: stderr.join().unwrap() };
    assert!(on_time, "the demo did not end: {}", text(&output.stdout));
    output
}

/// Pairs two new endpoints, both bound to `ip`, through payload files, and
/// returns their directories and the directory of the payload files.
fn pair_through_files(name: &str, ip: &str) -> (PathBuf, PathBuf, PathBuf) {
    let (a, b) = (directory(&format!("{name}-a")), directory(&format!("{name}-b")));
    let files = directory(&format!("{name}-x"));
    std::fs::create_dir_all(&files).unwrap();
    let (pa, pb) = (files.join("a.payload"), files.join("b.payload"));
    let wait = std::time::Duration::from_secs(10);
    let start = |dir: &PathBuf, out: &PathBuf, input: &PathBuf| {
        let mut running = Running::start(&[
            "pair",
            dir.to_str().unwrap(),
            "--bind",
            ip,
            "--allow-v1",
            "--payload-out",
            out.to_str().unwrap(),
            "--payload-in",
            input.to_str().unwrap(),
        ]);
        // Nothing is typed: standard input ends at once.
        drop(running.child.stdin.take());
        running
    };
    // Both run at once, and the output of each is read as it comes. Each
    // reads the other's file while the other's ceremony is open, or once it
    // has stored the record of this same pairing (spec 01, "Ceremony": "The
    // order does not matter"; review C51).
    let mut both = [(start(&a, &pa, &pb), &pa), (start(&b, &pb, &pa), &pb)];
    for (running, file) in &mut both {
        let printed = running.wait_for("payload: ", wait).unwrap_or_else(|| panic!("{}", running.shown()));
        assert!(running.wait_for("event: paired peer=1", wait).is_some(), "{}", running.shown());
        assert!(exited_ok(&mut running.child, wait), "{}", running.shown());
        assert!(running.reported_one_pair(wait), "{}", running.shown());
        // The file holds the payload bytes and nothing else: the bytes
        // whose text the demo printed, for a person and for a harness.
        let bytes = std::fs::read(file).unwrap();
        assert_eq!(base64url(&bytes), printed["payload: ".len()..], "{}", running.shown());
        // The `payload` event a harness reads carries the same text (review
        // C37).
        let expected = format!("event: payload text={}", base64url(&bytes));
        let events: Vec<&String> = running.seen.iter().filter(|line| line.starts_with("event: payload ")).collect();
        assert_eq!(events, [&expected], "{}", running.shown());
        assert!(shows_payload(running.seen.iter().map(String::as_str), &bytes), "{}", running.shown());
        // Spec 01, "Pairing payload": `version_max` 1; no will-relay or
        // will-hold flag (no `--hold`), bits 3 to 7 zero, and bit 0, which
        // no spec ties to anything the demo does, either way. `hints` "MAY
        // be empty" (review C40); if not, they are this endpoint's own
        // first-hand address and nothing else: the address it bound, as a
        // spec 04 entry (kind 0x01, alen 6, the IPv4 address, the port
        // big-endian), with `L` their length and nothing after them. A
        // loopback address is no hint (spec 04: "no pairing hint at a
        // loopback address"), so at one they must be empty.
        let bound: std::net::SocketAddrV4 = running.seen.iter().find_map(|line| line.strip_prefix("bound ")?.parse().ok()).unwrap_or_else(|| panic!("{}", running.shown()));
        let hints = if bound.ip().is_loopback() { Vec::new() } else { [&[1, 6][..], &bound.ip().octets(), &bound.port().to_be_bytes()].concat() };
        let length = u16::try_from(hints.len()).unwrap().to_be_bytes();
        assert_eq!((bytes[0], bytes[1] & !1), (1, 0), "{}", running.shown());
        let tail = &bytes[34..];
        assert!(tail == [0, 0] || tail == [&length[..], &hints].concat().as_slice(), "{}", running.shown());
    }
    (a, b, files)
}

/// Whether `child` ends, with success, within `wait`. A child that has not
/// ended by then is left to its owner to kill.
fn exited_ok(child: &mut std::process::Child, wait: std::time::Duration) -> bool {
    ended(child, wait).is_some_and(|status| status.success())
}

/// How `child` ended, if it ends within `wait`. A child that has not ended
/// by then is left to its owner to kill.
fn ended(child: &mut std::process::Child, wait: std::time::Duration) -> Option<std::process::ExitStatus> {
    let until = std::time::Instant::now() + wait;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if std::time::Instant::now() >= until {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Unpadded base64url (RFC 4648, section 5): spec 01's text form, to
/// compare a payload file's bytes with the text the demo printed.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            text.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    text
}

/// The bytes of `text`, unpadded base64url that [`base64url`] gives back
/// exactly (checked here, so a text it does not take is never used).
fn from_base64url(text: &str) -> Vec<u8> {
    canonical_base64url(text.as_bytes()).unwrap_or_else(|| panic!("{text:?}"))
}

/// Spec 01, "Encodings", Text, decided by the test itself and not by the
/// demo or the core: the bytes `text` decodes to, if every character is in
/// the base64url alphabet and re-encoding those bytes ([`base64url`])
/// "reproduces the input exactly"; otherwise `None`. So `=`, whitespace,
/// any other character outside the alphabet, an impossible length and
/// non-zero unused bits in the last character all give `None`.
fn canonical_base64url(text: &[u8]) -> Option<Vec<u8>> {
    let bytes = whole_bytes_of_base64url(text)?;
    (base64url(&bytes).as_bytes() == text).then_some(bytes)
}

/// The whole bytes that `text`'s characters spell, if every character is in
/// the base64url alphabet; bits left over after the last whole byte (unused
/// bits, or a lone last character) are ignored. Not the text rule: what a
/// lenient decoder would make of `text`.
fn whole_bytes_of_base64url(text: &[u8]) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bytes, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for &c in text {
        let value = ALPHABET.iter().position(|&a| a == c)?;
        (bits, count) = ((bits << 6) | value as u32, count + 6);
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
        }
    }
    Some(bytes)
}

/// Whether spec 01, as the test reads it, rejects typed `text`: text that
/// is not canonical base64url by the text rule, and canonical text of
/// other bytes by the length rule.
fn breaks_a_rule_of_text(text: &[u8]) -> bool {
    canonical_base64url(text).is_none_or(|bytes| breaks_the_length_rule(&bytes))
}

/// The line the demo prints over the payload text a person is to copy.
const HEADING: &str = "This endpoint's pairing payload. Give it to the peer over a channel only the two of you control:";

/// Whether `lines`, all that one run of `pair` printed, show `bytes`, the
/// payload file the run wrote, as its payload: the line under the heading,
/// the text a person copies, and the `payload:` line, each once, are each
/// the unpadded base64url of exactly those bytes (spec 01, "Encodings";
/// review C35).
fn shows_payload<'a>(lines: impl IntoIterator<Item = &'a str>, bytes: &[u8]) -> bool {
    let (lines, expected): (Vec<&str>, String) = (lines.into_iter().collect(), base64url(bytes));
    let copied: Vec<&str> = lines.windows(2).filter(|pair| pair[0] == HEADING).map(|pair| pair[1]).collect();
    let tagged: Vec<&str> = lines.iter().filter_map(|line| line.strip_prefix("payload: ")).collect();
    copied == [expected.as_str()] && tagged == [expected.as_str()]
}

/// Writes `content` to `path` whole: to a temporary file first, then
/// renamed, so that a demo polling for the file never sees half of it.
fn write_whole(path: &std::path::Path, content: &[u8]) {
    let temporary = path.with_extension("partial");
    std::fs::write(&temporary, content).unwrap();
    std::fs::rename(&temporary, path).unwrap();
}

/// `path` (absolute, on a drive) through this machine's administrative
/// share of its drive: `C:\x` as `\\localhost\C$\x`. Whether this user may
/// use the share is for the caller to look up.
#[cfg(windows)]
fn through_share(path: &std::path::Path) -> Option<PathBuf> {
    let (drive, rest) = path.to_str()?.split_once(":\\")?;
    Some(PathBuf::from(format!(r"\\localhost\{drive}$\{rest}")))
}

/// The commands a harness drives, and their event lines: two endpoints pair
/// through payload files; one writes a datagram to a file, the other reads
/// it (spec 06's file bearer, milestone 3's second bearer); `/echo` and the
/// end of `/status` are marked. A payload and a packet are kept apart (spec
/// 06, "A pairing payload on a file"): a payload file read as a packet opens
/// nothing, and a packet given to a pairing is rejected, the pairing open.
#[test]
fn the_demo_pairs_through_files_and_carries_a_file() {
    let (a, b, files) = pair_through_files("file", "127.0.0.1");
    let packet = files.join("datagram");
    let output = demo_with_in(&["run", a.to_str().unwrap()], "/echo one\n/status\n/file-out datagram hello by file\n/quit\n", &files);
    let shown = text(&output.stdout);
    // Each run ends at `/quit` with success, not after what it printed.
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("event: echo token=one"), "{shown}");
    assert!(shown.contains("end status"), "{shown}");
    assert!(shown.contains("event: file_written peer=1"), "{shown}");
    // The datagram's bytes, taken before anything reads the file: a reader
    // never changes the medium, whether the file opened or not (spec 06,
    // rule 8: "does not delete, rename, move, mark or rewrite a file it was
    // given"; review C57).
    let datagram = std::fs::read(&packet).unwrap();
    assert_eq!(datagram.len(), 139);
    let a_file = files.join("a.payload");
    let a_payload = std::fs::read(&a_file).unwrap();
    // The same packet under a name a payload file could have, and dated long
    // ago (2000-01-01): a reader that decided by a file's name or its
    // timestamps would not open it (spec 06, rule 3: "A reader MUST NOT use a
    // file's name, its timestamps or any other property of the file system
    // to decide anything"; review C56). A's payload file is dated so too, so
    // that a reader that marked or rewrote it, even with the same bytes,
    // would be seen.
    let ordinary = files.join("ordinary.payload");
    std::fs::copy(&packet, &ordinary).unwrap();
    let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400 * 10_957);
    for file in [&ordinary, &a_file] {
        std::fs::File::options().write(true).open(file).unwrap().set_modified(long_ago).unwrap();
    }
    let modified = |file: &std::path::Path| std::fs::metadata(file).unwrap().modified().unwrap();
    let given = [(&a_file, a_payload.clone(), modified(&a_file)), (&ordinary, datagram.clone(), long_ago), (&packet, datagram.clone(), modified(&packet))];
    let wait = std::time::Duration::from_secs(10);
    let mut reader = Running::start_in(&["run", b.to_str().unwrap()], &files);
    // What B shows of its pair (`/status`: its counters, the sealed counter
    // `n` of what it sends and the `a` it has had acknowledged, and its count
    // of validations, on a line of its own: review C78) and what its store
    // holds (every file but the store's lock, which B holds open), as they
    // stand: before A's payload file is read, and after (review C75).
    let state = |running: &mut Running| {
        let from = running.seen.len();
        running.type_line("/status");
        assert!(running.wait_for("end status", wait).is_some(), "{}", running.shown());
        let shown: Vec<String> = running.seen[from..]
            .iter()
            .filter(|s| s.starts_with("peer 1 (") || s.starts_with("    counters: ") || s.starts_with("    validations succeeded "))
            .cloned()
            .collect();
        let mut stored: Vec<(std::ffi::OsString, Vec<u8>)> = std::fs::read_dir(&b)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.file_name().is_some_and(|name| name != "lock"))
            .map(|path| (path.file_name().unwrap().to_owned(), std::fs::read(&path).unwrap()))
            .collect();
        stored.sort();
        (shown, stored)
    };
    let before = state(&mut reader);
    reader.type_line("/file-in a.payload");
    assert!(reader.wait_for("event: file_read path=a.payload ", wait).is_some(), "{}", reader.shown());
    let after = state(&mut reader);
    for line in ["peer 1 (", "    counters: "] {
        assert_eq!(before.0.iter().filter(|s| s.starts_with(line)).count(), 1, "{line}: {}", reader.shown());
    }
    assert!(before.0.iter().any(|s| s == "    validations succeeded 0"), "{}", reader.shown());
    assert_eq!(before, after, "{}", reader.shown());
    reader.type_raw(b"/file-in ordinary.payload\n/file-in datagram\n/file-in ordinary.payload\n/quit\n");
    assert!(exited_ok(&mut reader.child, wait), "{}", reader.shown());
    assert!(reader.rest(wait), "{}", reader.shown());
    let shown = reader.shown();
    drop(reader);
    // A's payload file, given as a packet, and first, opens nothing (spec
    // 06, "A pairing payload on a file": "A pairing payload handed to the
    // reader of this section ... is dropped") and changes no state that is
    // seen (rule 7, "A file that does not open changes nothing"): what
    // `/status` shows of the pair, B's counters with them, its count of
    // validations, and the files of B's store are the same after it as
    // before (review C75, C78), and the packet read after it still opens
    // (review C58). The packet opens under the name it is given, once: the
    // file it was copied from, and the same name again, then open nothing
    // (rule 10). Every file B was given is, after
    // B, as it was before: its bytes and its time of last change.
    let reads: Vec<&str> = shown.lines().filter(|line| line.starts_with("event: file_read ")).collect();
    let expected = [
        "event: file_read path=a.payload result=nothing",
        "event: file_read path=ordinary.payload result=opened",
        "event: file_read path=datagram result=nothing",
        "event: file_read path=ordinary.payload result=nothing",
    ];
    assert_eq!(reads, expected, "{shown}");
    for (file, bytes, time) in &given {
        assert_eq!(&std::fs::read(file).unwrap(), bytes, "{}", file.display());
        assert_eq!(modified(file), *time, "{}", file.display());
    }
    // The data opened from the file says so, and nothing else is delivered.
    let delivered: Vec<&str> = shown.lines().filter(|line| line.starts_with("event: delivered ")).collect();
    assert_eq!(delivered, [format!("event: delivered peer=1 len=13 hex={} via=file", "68656c6c6f2062792066696c65")], "{shown}");
    // The other way: the datagram, a packet, given to a pairing as its
    // `--payload-in` file is rejected by spec 01's length rule (139 bytes,
    // more than any payload's 100; checked here by the test's own rule),
    // nothing is stored, the pairing stays open, and the file is left as it
    // was. The text of a ceremony of the test's own, open, then pairs: "the
    // endpoint never guesses which one a file is for".
    // The file is dated long ago first, so that a pairing that rewrote it on
    // rejecting it, even with the same bytes, would be seen (spec 06, rule
    // 8: "whether it opened or not"; review C67).
    assert!(breaks_the_length_rule(&datagram));
    std::fs::File::options().write(true).open(&packet).unwrap().set_modified(long_ago).unwrap();
    let before_refusal = modified(&packet);
    let c = directory("file-c");
    let peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    let mut third = Running::start(&["pair", c.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", packet.to_str().unwrap()]);
    let refused = third.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{}", third.shown());
    assert!(third.wait_for("Paste the peer's payload", wait).is_some(), "{}", third.shown());
    assert!(holds_no_pair(&c));
    third.type_line(&offered(&peer));
    assert!(third.wait_for("event: paired peer=1", wait).is_some(), "{}", third.shown());
    assert!(exited_ok(&mut third.child, wait), "{}", third.shown());
    assert!(third.reported_one_pair(wait), "{}", third.shown());
    assert!(holds_a_pair(&c));
    assert_eq!(std::fs::read(&packet).unwrap(), datagram);
    assert_eq!(modified(&packet), before_refusal);
    drop(third);
    // `/status` counts validations on a line of its own.
    let output = demo_with(&["run", b.to_str().unwrap()], "/status\n/quit\n");
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    assert!(shown.contains("\n    validations succeeded 0\n"), "{shown}");
    for dir in [a, b, c, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A demo started with its standard input and output kept, whose output
/// lines are read as they come, and the form its events are printed in.
/// Killed when dropped.
struct Running {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
    seen: Vec<String>,
    form: Form,
}

impl Running {
    fn start(arguments: &[&str]) -> Self {
        Self::start_in(arguments, std::path::Path::new("."))
    }

    /// As [`Running::start`], with `cwd` as the demo's working directory.
    fn start_in(arguments: &[&str], cwd: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mdp-demo"))
            .args(arguments)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("the demo runs");
        let stdout = child.stdout.take().unwrap();
        let (send, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let form = if arguments.windows(2).any(|pair| pair == ["--events", "json"]) { Form::Json } else { Form::Text };
        Self { child, lines, seen: Vec::new(), form }
    }

    fn type_line(&mut self, line: &str) {
        self.type_raw(format!("{line}\n").as_bytes());
    }

    /// Writes `bytes` to standard input as they are, terminator and all.
    fn type_raw(&mut self, bytes: &[u8]) {
        use std::io::Write;
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(bytes).unwrap();
        stdin.flush().unwrap();
    }

    /// The first line from now on that starts with `prefix`, waiting no
    /// longer than `wait`.
    fn wait_for(&mut self, prefix: &str, wait: std::time::Duration) -> Option<String> {
        let deadline = std::time::Instant::now() + wait;
        loop {
            let left = deadline.checked_duration_since(std::time::Instant::now())?;
            let line = self.lines.recv_timeout(left).ok()?;
            self.seen.push(line.clone());
            if line.starts_with(prefix) {
                return Some(line);
            }
        }
    }

    /// Every line still to come, until the output ends, waiting no longer
    /// than `wait` in all: whether it ended, so that `seen` is all of it.
    fn rest(&mut self, wait: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(error) => return error == std::sync::mpsc::RecvTimeoutError::Disconnected,
            }
        }
    }

    /// Once the demo has ended: whether all it printed, to the end of its
    /// output, reports one pair, once, in the run's form (review C33, C34).
    fn reported_one_pair(&mut self, wait: std::time::Duration) -> bool {
        self.rest(wait) && reports_one_pair(self.seen.iter().map(String::as_str), self.form)
    }

    fn shown(&self) -> String {
        self.seen.join("\n")
    }

    /// Whether this run of `pair` is still going, and so its ceremony still
    /// open: `pair` ends once its pair record is stored or its input ends
    /// (spec 01, "Ceremony"). A peer's payload is given to another demo only
    /// while this holds, or once this run has stored the record of that same
    /// pairing (the order does not matter); never after its ceremony ended
    /// otherwise (review C51).
    fn offering(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The names in `dir` that start with `pair-`. The directory must exist and
/// be read without error: a directory that is gone is no evidence of
/// anything.
fn pair_entries(dir: &std::path::Path) -> Vec<String> {
    assert!(dir.is_dir(), "missing endpoint directory: {}", dir.display());
    let names = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned());
    names.filter(|name| name.starts_with("pair-")).collect()
}

/// Whether `dir` holds exactly one stored pair, peer 1: a state file
/// `pair-1.state`, and no other pair's state.
fn holds_a_pair(dir: &std::path::Path) -> bool {
    let states: Vec<String> = pair_entries(dir).into_iter().filter(|name| name.ends_with(".state")).collect();
    states == ["pair-1.state"] && dir.join("pair-1.state").is_file()
}

/// Whether `dir` holds nothing of any pair: no `pair-` entry at all.
fn holds_no_pair(dir: &std::path::Path) -> bool {
    pair_entries(dir).is_empty()
}

/// The form a run prints its events in: `--events text`, the default, or
/// `--events json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Text,
    Json,
}

/// The words of a JSON `paired` event, for the name of a store directory,
/// which the `paired:` sentence prints (review C34): on Unix as the event
/// has them; on Windows, whose file names hold no `"` and no `:`, without
/// those.
#[cfg(unix)]
const LOOKALIKE: &str = r#"{"t":0.000,"ev":"paired"}"#;
#[cfg(not(unix))]
const LOOKALIKE: &str = "{t 0.000,ev paired}";

/// The form in which `line` is a `paired` event, if it is one: a line laid
/// out as the demo prints an event named `paired`, as text (`event: paired`
/// and its fields) or as JSON (`{"t":<seconds>,"ev":"paired"`, its fields,
/// and the closing brace). Words of an event inside a line, as a path the
/// demo prints can hold them, are not an event (review C34).
fn paired_event(line: &str) -> Option<Form> {
    if line == "event: paired" || line.starts_with("event: paired ") {
        return Some(Form::Text);
    }
    let time = line.strip_prefix(r#"{"t":"#)?;
    let rest = time.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    let fields = rest.strip_prefix(r#","ev":"paired""#).filter(|_| rest.len() < time.len())?;
    (fields == "}" || (fields.starts_with(',') && fields.ends_with('}'))).then_some(Form::Json)
}

/// Whether `lines`, all that one run of `pair` printed, report one pair,
/// once: one `paired:` sentence and one `paired` event, in `form`, the
/// form the run was asked for, and none in the other.
fn reports_one_pair<'a>(lines: impl IntoIterator<Item = &'a str>, form: Form) -> bool {
    let (mut sentences, mut events) = (0, Vec::new());
    for line in lines {
        sentences += usize::from(line.starts_with("paired:"));
        events.extend(paired_event(line));
    }
    sentences == 1 && events == [form]
}

/// Whether `lines`, all that one run of `pair` printed, report no pair: no
/// `paired:` sentence and no `paired` event, as text or as JSON.
fn reports_no_pair<'a>(mut lines: impl Iterator<Item = &'a str>) -> bool {
    !lines.any(|line| line.starts_with("paired:") || paired_event(line).is_some())
}

/// Spec 01, "Encodings", and checks 8 and 10, at the demo's own prompts
/// and files. A payload file holds the payload bytes and nothing else, and
/// `--payload-in` takes the whole file as the payload (spec 06, "A pairing
/// payload on a file"): the exact bytes `--payload-out` writes are
/// accepted; the same bytes with a line break added are rejected, nothing
/// is stored, and the pairing stays open for typed text; a file that holds
/// the text form is rejected too, with words that say so, and the pairing
/// then takes the same payload typed as text. Typed text is
/// taken exactly: with a space or a tab at either end or inside, or with
/// `=` padding, it is rejected with a reason, nothing is stored, and the
/// pairing stays open; the `\r\n` or `\n` that ends a typed line is not
/// part of the text.
#[test]
fn the_demo_takes_pairing_text_exactly() {
    let (a, b, c, files) = (directory("exact-a"), directory("exact-b"), directory("exact-c"), directory("exact-x"));
    std::fs::create_dir_all(&files).unwrap();
    let (pa, pb, padded, text_file) =
        (files.join("a.payload"), files.join("b.payload"), files.join("a-padded.payload"), files.join("a-text.payload"));
    let path = |p: &PathBuf| p.to_str().unwrap().to_string();
    let wait = std::time::Duration::from_secs(10);
    let printed = |running: &mut Running| {
        let line = running.wait_for("payload: ", wait).unwrap_or_default();
        line.strip_prefix("payload: ").unwrap_or_default().to_string()
    };

    // B writes its payload file and waits for A's, which is not there yet.
    let mut second = Running::start(&["pair", &path(&b), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", &path(&pb), "--payload-in", &path(&padded)]);
    let b_text = printed(&mut second);
    // A reads B's file exactly as B wrote it: accepted.
    let mut first = Running::start(&["pair", &path(&a), "--bind", "127.0.0.1", "--allow-v1", "--hold", "--payload-out", &path(&pa), "--payload-in", &path(&pb)]);
    let a_text = printed(&mut first);
    assert!(first.wait_for("event: paired peer=1", wait).is_some(), "{}", first.shown());
    // B's ceremony was open while A took its payload (review C51).
    assert!(second.offering(), "{}", second.shown());
    assert!(exited_ok(&mut first.child, wait), "{}", first.shown());
    assert!(first.reported_one_pair(wait), "{}", first.shown());
    assert!(holds_a_pair(&a));
    // Each file holds the payload bytes, `36 + L` of them, and nothing
    // else: the bytes whose text the demo printed.
    let (a_bytes, b_bytes) = (std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
    for (bytes, printed) in [(&a_bytes, &a_text), (&b_bytes, &b_text)] {
        assert_eq!(bytes.len(), 36 + usize::from(u16::from_be_bytes([bytes[34], bytes[35]])));
        assert_eq!(&base64url(bytes), printed);
    }
    // `caps` is what each run was told (spec 01, "Pairing payload"; review
    // C39): A, given `--hold`, will relay and will hold; B, given no
    // option, offers neither. Bits 3 to 7 are zero. Bit 0 ("accepts
    // inbound") is not checked: spec 01 only names it, and no spec or option
    // of the demo says when it is set. Each says `version_max` 1.
    assert_eq!(a_bytes[1] & !1, 0b0000_0110, "--hold must advertise relay and hold");
    assert_eq!(b_bytes[1] & !1, 0, "the ordinary demo advertised capabilities it did not offer");
    assert_eq!((a_bytes[0], b_bytes[0]), (1, 1));

    // A's bytes with a line break added, in a file: rejected, and the
    // pairing stays open. The valid payload is whole before the byte added,
    // so spec 01's length rule is the only rule broken and the reason is
    // the length whatever order the checks run in (spec 01 check 7,
    // "trailing bytes").
    write_whole(&padded, &[&a_bytes[..], b"\n"].concat());
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.contains("length") && refused.contains("still open"), "{}", second.shown());
    assert!(!refused.contains("holds text"), "{refused}");
    assert!(holds_no_pair(&b));

    // A file that holds the text form: rejected, with a reason; the pairing
    // stays open, and the same payload typed as text completes it (spec 01
    // check 10; review C17). The payload is that of D, a ceremony of its own
    // still open, given to C and to no one else: a displayed payload is good
    // for exactly one pairing (spec 01; review C18).
    let d = directory("exact-d");
    let (mut fourth, d_text) = a_peer(&d, &[]);
    std::fs::write(&text_file, &d_text).unwrap();
    let mut third = Running::start(&["pair", &path(&c), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", &path(&text_file)]);
    let refused = third.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.contains("holds text") && refused.contains("still open"), "{}", third.shown());
    assert!(third.wait_for("Paste the peer's payload", wait).is_some(), "{}", third.shown());
    assert!(holds_no_pair(&c));
    third.type_line(&d_text);
    assert!(third.wait_for("event: paired peer=1", wait).is_some(), "{}", third.shown());
    assert!(exited_ok(&mut third.child, wait), "{}", third.shown());
    assert!(third.reported_one_pair(wait), "{}", third.shown());
    assert!(holds_a_pair(&c));
    // D's ceremony was open all the while C took its payload (review C51).
    assert!(fourth.offering(), "{}", fourth.shown());
    drop((third, fourth));

    // Typed with whitespace or padding: each rejected, nothing stored.
    let half = a_text.len() / 2;
    for bad in [
        format!(" {a_text}"),
        format!("{a_text} "),
        format!("{a_text} \r"),
        format!("{}\t{}", &a_text[..half], &a_text[half..]),
        format!("{} {}", &a_text[..half], &a_text[half..]),
        format!("{a_text}="),
        // A second `\r`: only one terminator is removed.
        format!("{a_text}\r\r"),
    ] {
        second.type_line(&bad);
        let refused = second.wait_for("payload rejected", wait);
        assert!(refused.is_some_and(|line| line.contains("still open")), "{bad:?}\n{}", second.shown());
        assert!(holds_no_pair(&b), "{bad:?}");
    }
    // A line that is not UTF-8, through the demo's own reader: rejected,
    // and the pairing stays open (review C20). It is A's exact text with the
    // byte 0xff inserted, so a reader that dropped that byte would submit
    // the valid text and pair (review C25).
    let mut invalid = a_text.as_bytes().to_vec();
    invalid.insert(half, 0xff);
    invalid.push(b'\n');
    second.type_raw(&invalid);
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.contains("still open"), "{}", second.shown());
    assert!(holds_no_pair(&b));

    // The exact text, ended by `\r\n` as a Windows console ends a line,
    // after the rejected file and the rejected lines: accepted by the same
    // pairing. Another peer's valid text at once, already waiting, offered
    // to this run only: the ceremony makes one pair record and no other
    // (spec 01, "Ceremony"; review C1), and not by passing over a repeat of
    // the text it took (review C84).
    // Neither entry is rejected on the way: the first, ended by `\r\n`, is
    // the one that pairs (review C7). Both are ended by `\r\n`, so a valid
    // entry skipped without a word is not rescued by the other (review C10).
    // The run's whole output, to its end, reports the pair once (review C33).
    // A's ceremony has ended by storing the record of this same pairing,
    // made from B's payload: B's taking A's is its other half (spec 01,
    // "Ceremony": "The order does not matter"; review C51).
    let before = second.seen.len();
    let other = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    second.type_raw(format!("{a_text}\r\n{}\r\n", offered(&other)).as_bytes());
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert!(!second.seen[before..].iter().any(|s| s.starts_with("payload rejected")), "{}", second.shown());
    assert!(holds_a_pair(&a) && holds_a_pair(&b));
    // The two sides are opposite, and each is the one spec 01 gives: lo for
    // the endpoint whose `E` (bytes 2 to 33 of its payload) is lower as a
    // 32-byte string, first byte most significant (review C27).
    let (a_side, b_side) = if a_bytes[2..34] < b_bytes[2..34] { ("Lo", "Hi") } else { ("Hi", "Lo") };
    for (running, side, bytes) in [(&first, a_side, &a_bytes), (&second, b_side, &b_bytes)] {
        assert!(shows_payload(running.seen.iter().map(String::as_str), bytes), "{}", running.shown());
        let expected = format!("event: paired peer=1 side={}", side.to_lowercase());
        assert!(running.seen.iter().any(|line| line == &expected), "{}", running.shown());
        let sentence = format!("paired: this is peer 1 here ({side} side). ");
        assert!(running.seen.iter().any(|line| line.starts_with(&sentence)), "{}", running.shown());
    }
    drop((first, second));

    // B kept the key its file carried through the rejections, and the two
    // records agree: a datagram A seals to a file, B opens.
    let output = demo_with_in(&["run", &path(&a)], "/file-out datagram after the retries\n/quit\n", &files);
    assert!(output.status.success() && text(&output.stdout).contains("event: file_written peer=1"), "{}", text(&output.stdout));
    let output = demo_with_in(&["run", &path(&b)], "/file-in datagram\n/quit\n", &files);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    assert!(shown.lines().any(|line| line == "event: file_read path=datagram result=opened"), "{shown}");
    let delivered = format!("event: delivered peer=1 len=17 hex={} via=file", "6166746572207468652072657472696573");
    assert!(shown.lines().any(|line| line == delivered), "{shown}");

    for dir in [a, b, c, d, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Enter pressed with nothing typed gives no text, and the pairing stays
/// open: after two lines of text that are rejected (the text with `=`, then
/// with one character too many), the exact text typed afterwards is
/// accepted.
#[test]
fn the_demo_takes_an_empty_typed_line_as_no_text() {
    let (a, b) = (directory("empty-a"), directory("empty-b"));
    let path = |p: &PathBuf| p.to_str().unwrap().to_string();
    let wait = std::time::Duration::from_secs(10);
    let mut first = Running::start(&["pair", &path(&a), "--bind", "127.0.0.1", "--allow-v1"]);
    let a_text = first.wait_for("payload: ", wait).unwrap().strip_prefix("payload: ").unwrap().to_string();
    let mut second = Running::start(&["pair", &path(&b), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(second.wait_for("Paste the peer's payload", wait).is_some(), "{}", second.shown());
    second.type_raw(b"\n\r\n");
    // A line that is text, and is rejected, marks where the blank lines
    // end: the first rejection must be this one's. It is A's text with `=`
    // added: without the `=` it is the valid text, so spec 01's text rule
    // ("That excludes `=`") is the only rule it breaks, whatever order the
    // checks run in, and the demo names that cause. A lone `=` would decode,
    // as padding of nothing, to no bytes, which breaks the length rule too,
    // and the reason would depend on the order (review C48).
    second.type_line(&format!("{a_text}="));
    let marker = second.wait_for("payload rejected", wait).expect("padding rejection");
    assert!(marker.contains("padding"), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // A's text with one alphabet character added: an impossible length (4n
    // + 1 characters; spec 01 check 8). A reader that took the alphabet as
    // its only test and ignored a dangling last character would hand over
    // A's payload, and pair; the `=` line above does not show that (review
    // C54). Rejected, for any reason.
    let dangling = format!("{a_text}A");
    assert!(a_text.len().is_multiple_of(4) && breaks_a_rule_of_text(dangling.as_bytes()));
    assert_eq!(whole_bytes_of_base64url(dangling.as_bytes()), Some(from_base64url(&a_text)));
    second.type_line(&dangling);
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{}", second.shown());
    assert!(holds_no_pair(&b));
    second.type_raw(format!("{a_text}\n").as_bytes());
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert!(holds_a_pair(&b));
    // A's ceremony was open all the while B took its payload (review C51).
    assert!(first.offering(), "{}", first.shown());
    drop((first, second));
    for dir in [a, b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Starts `pair` for a new endpoint in `dir`, bound to 127.0.0.1 and with
/// any `more` arguments, and gives it back with the payload text it
/// printed, for another pairing to be given.
fn a_peer(dir: &std::path::Path, more: &[&str]) -> (Running, String) {
    let mut arguments = vec!["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"];
    arguments.extend_from_slice(more);
    let mut running = Running::start(&arguments);
    let line = running.wait_for("payload: ", std::time::Duration::from_secs(10));
    let line = line.unwrap_or_else(|| panic!("no payload: {}", running.shown()));
    (running, line["payload: ".len()..].to_string())
}

/// The payload text of `peer`, a ceremony of the test's own, taken at the
/// moment it is given to a demo. Spec 01, "Ceremony": each endpoint gives
/// its payload to the other during the ceremony, so a text is given only
/// while the ceremony that offers it is open; the core gives no payload
/// once it has ended, and the test then fails (review C51).
fn offered(peer: &mdp::pairing::Ceremony) -> String {
    peer.payload_text().expect("the ceremony that offers this payload has ended")
}

/// Spec 06, "A pairing payload on a file": the payload is the whole content
/// of the file; spec 01 check 7 rejects one under 36 bytes. An empty file
/// is such a payload, not an absent one: it is rejected at once, nothing is
/// stored, and the pairing stays open for the text typed after it (review
/// R2).
#[test]
fn the_demo_rejects_an_empty_payload_file() {
    let (a, b, files) = (directory("empty-file-a"), directory("empty-file-b"), directory("empty-file-x"));
    std::fs::create_dir_all(&files).unwrap();
    let empty = files.join("empty.payload");
    std::fs::write(&empty, b"").unwrap();
    let wait = std::time::Duration::from_secs(10);
    let (mut first, a_text) = a_peer(&a, &[]);
    let mut second = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", empty.to_str().unwrap()]);
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    // An empty file has no field but its length: "A payload is at least 36
    // bytes" is the one rule it can break, so the reason is fixed.
    assert!(refused.contains("length") && refused.contains("still open"), "{}", second.shown());
    // Nothing stored at the rejection: the valid text is typed only after it
    // (review C13).
    assert!(holds_no_pair(&b), "{}", second.shown());
    second.type_line(&a_text);
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert!(holds_a_pair(&b));
    // A's ceremony was open all the while B took its payload (review C51).
    assert!(first.offering(), "{}", first.shown());
    drop((first, second));
    for dir in [a, b, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Spec 06, "A pairing payload on a file": "the payload is the whole content
/// of the file". A valid payload with bytes before it (a line break, `\r\n`,
/// a space, a UTF-8 byte order mark, a NUL) or inside it, given as
/// `--payload-in`, is rejected: a reader that dropped them would hand over
/// the valid payload and pair (review C42). Nothing is stored and the pairing
/// stays open. The same bytes at the start of a typed line are part of the
/// text (spec 01, "Encodings": "reproduces the input exactly") and rejected
/// too; the line break and the space are not typed here, because a line
/// break ends a line (an empty line is no text, tested above) and a leading
/// space is tested above. Then the exact text, typed, pairs.
#[test]
fn the_demo_takes_the_whole_payload_file_and_nothing_less() {
    let files = directory("framed-x");
    std::fs::create_dir_all(&files).unwrap();
    let wait = std::time::Duration::from_secs(10);
    let extras: [&[u8]; 5] = [b"\n", b"\r\n", b" ", b"\xef\xbb\xbf", b"\0"];
    for (i, (extra, leading)) in extras.iter().flat_map(|extra| [(*extra, true), (*extra, false)]).enumerate() {
        // A ceremony of this test's own, never completed: its payload is
        // given to one pairing only (spec 01; review C18). The file must be
        // rejected by spec 01's length rule, which the test checks itself:
        // the bytes put in move bytes of `E` into the length field, and for
        // some keys that makes another valid payload (review C43). A peer
        // whose payload would give one is not used; another is drawn. The
        // one drawn is kept, its ceremony open, until this pairing has ended:
        // its text is given at the end from the open ceremony (review C51).
        let (peer, content) = loop {
            let peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
            let bytes = peer.payload().unwrap().to_vec();
            assert!(!breaks_the_length_rule(&bytes));
            let at = if leading { 0 } else { bytes.len() / 2 };
            let content = [&bytes[..at], extra, &bytes[at..]].concat();
            if breaks_the_length_rule(&content) {
                break (peer, content);
            }
        };
        let exact = offered(&peer);
        let (dir, file) = (directory(&format!("framed-{i}")), files.join(format!("framed-{i}.payload")));
        std::fs::write(&file, &content).unwrap();
        let mut running = Running::start(&["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", file.to_str().unwrap()]);
        let refused = running.wait_for("payload rejected", wait).unwrap_or_default();
        assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{content:?}\n{}", running.shown());
        assert!(holds_no_pair(&dir), "{content:?}");
        for typed in ["\u{feff}", "\0", "\r", "\t"] {
            running.type_line(&format!("{typed}{exact}"));
            let refused = running.wait_for("payload rejected", wait).unwrap_or_default();
            assert!(refused.ends_with("still open."), "{typed:?}\n{}", running.shown());
            assert!(holds_no_pair(&dir), "{typed:?}");
        }
        running.type_line(&offered(&peer));
        assert!(running.wait_for("event: paired peer=1", wait).is_some(), "{content:?}\n{}", running.shown());
        assert!(exited_ok(&mut running.child, wait), "{}", running.shown());
        assert!(running.reported_one_pair(wait), "{}", running.shown());
        assert!(holds_a_pair(&dir));
        drop(running);
        let _ = std::fs::remove_dir_all(dir);
    }
    let _ = std::fs::remove_dir_all(files);
}

/// Spec 01, "Pairing payload", computed here from the bytes alone and not by
/// the core: "A payload is at least 36 bytes. Let `L` be the 2-byte length
/// field at offset 34. A receiver MUST reject the payload unless `L` is at
/// most 64 and the payload is exactly `36 + L` bytes." `len16` is big-endian
/// (spec 00).
fn breaks_the_length_rule(payload: &[u8]) -> bool {
    payload.len() < 36 || {
        let length = usize::from(u16::from_be_bytes([payload[34], payload[35]]));
        length > 64 || payload.len() != 36 + length
    }
}

/// Spec 01, "Ceremony": "A received payload that is rejected is discarded
/// and the ceremony continues". What is discarded is that payload, not a
/// pair an earlier ceremony made (review C41). In a directory that already
/// holds a pair, a pairing given a rejected text, a rejected file or an
/// empty file, each until its input ends, leaves that pair's state byte for
/// byte as it was and adds nothing; the pair still works afterwards.
#[test]
fn the_demo_keeps_a_stored_pair_through_a_rejected_pairing() {
    let (a, b, files) = pair_through_files("kept", "127.0.0.1");
    let (bad, empty) = (files.join("bad.payload"), files.join("empty.payload"));
    std::fs::write(&bad, b"not a payload\n").unwrap();
    std::fs::write(&empty, b"").unwrap();
    let state = a.join("pair-1.state");
    let names = |dir: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    };
    let (kept, entries) = (std::fs::read(&state).unwrap(), names(&a));
    assert!(holds_a_pair(&a), "{entries:?}");
    let pair = ["pair", a.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"];
    for (more, input) in [(None, "=\n"), (Some(&bad), ""), (Some(&empty), "")] {
        let mut arguments = pair.map(std::ffi::OsString::from).to_vec();
        arguments.extend(more.into_iter().flat_map(|file| ["--payload-in".into(), file.as_os_str().to_owned()]));
        let output = demo_with(&arguments, input);
        let shown = text(&output.stdout);
        assert_eq!(output.status.code(), Some(1), "{more:?}\n{shown}");
        let refused: Vec<&str> = shown.lines().filter(|line| line.starts_with("payload rejected")).collect();
        assert!(refused.len() == 1 && refused[0].ends_with("Nothing was stored; this pairing is still open."), "{more:?}\n{shown}");
        assert!(reports_no_pair(shown.lines()), "{more:?}\n{shown}");
        assert_eq!(std::fs::read(&state).ok().as_ref(), Some(&kept), "{more:?}: the stored pair's state changed\n{shown}");
        assert_eq!(names(&a), entries, "{more:?}\n{shown}");
    }
    // A seals a datagram to a file under its pair 1; B, its peer 1, opens it.
    let output = demo_with_in(&["run", a.to_str().unwrap()], "/file-out kept-check still paired\n/quit\n", &files);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    assert!(shown.lines().any(|line| line.starts_with("event: file_written peer=1 path=kept-check ")), "{shown}");
    let output = demo_with_in(&["run", b.to_str().unwrap()], "/file-in kept-check\n/quit\n", &files);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    let delivered = format!("event: delivered peer=1 len=12 hex={} via=file", "7374696c6c20706169726564");
    assert!(shown.lines().any(|line| line == delivered), "{shown}");
    assert!(shown.lines().any(|line| line == "event: file_read path=kept-check result=opened"), "{shown}");
    for dir in [a, b, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A typed line is read no further than the longest line that can hold a
/// payload's text (134 characters and `\r\n`): a longer one is rejected as
/// soon as that much of it has come, without waiting for its end or
/// holding all of it, and the rest of it, up to its line break, belongs to
/// the same rejected line: a valid text at its end is not taken. A line
/// whose line break is its 137th byte is whole, and the next line is its
/// own. The pairing stays open for the next line (review R3). The peer's
/// payload is the longest there is, so its text is the longest spec 01
/// accepts: with one byte more it is rejected, and as it is, ended by
/// `\r\n` (the whole 137 bytes), it pairs (review C22). First, that text
/// with a `-` written as `+`, or a `_` as `/`, the standard Base64
/// alphabet's characters in their places, is rejected and the pairing
/// stays open (spec 01, "Encodings", Text: base64url, and "re-encoding the
/// decoded bytes reproduces the input exactly"; review C47). Its first hint
/// bytes, `fb ff ff`, start on a three-byte boundary and are `-___` in the
/// text, so it has both by construction, and the length is unchanged: a
/// reader that took the standard alphabet would recover the valid text.
/// Before those, the text with one unused bit of its last character set
/// is rejected (spec 01, "Encodings", Text: "non-zero unused bits in the
/// last character"; review C49).
#[test]
fn the_demo_reads_no_more_of_a_typed_line_than_a_payload_needs() {
    let b = directory("long-line-b");
    let wait = std::time::Duration::from_secs(10);
    let mut hints = [7u8; mdp::pairing::MAX_HINTS];
    hints[..3].copy_from_slice(&[0xfb, 0xff, 0xff]);
    let peer = mdp::pairing::Ceremony::start_v1(0, &hints).unwrap();
    let a_text = peer.payload_text().unwrap();
    assert_eq!((peer.payload().unwrap().len(), a_text.len()), (100, 134));
    assert_eq!(&a_text[48..52], "-___");
    let mut second = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(second.wait_for("Paste the peer's payload", wait).is_some(), "{}", second.shown());
    // The last byte, 0x07, ends the text in `Bw`, whose last four bits are
    // unused and zero; `x` sets one of them and changes nothing else, so a
    // reader that decoded the text ignoring those bits would hand the
    // ceremony the valid payload, and pair (review C49).
    let head = a_text.strip_suffix('w').expect("0x07 ends in canonical Bw");
    let unused = format!("{head}x");
    assert!(canonical_base64url(unused.as_bytes()).is_none());
    second.type_line(&unused);
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.contains("still open"), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // `+` and `/` stand for the same values in the standard alphabet as
    // `-` and `_` in base64url, so read that way each is the valid payload:
    // spec 01's text rule ("characters outside the alphabet") is the only
    // rule it breaks, and the demo names that cause whatever order the
    // checks run in.
    for bad in [a_text.replacen('-', "+", 1), a_text.replacen('_', "/", 1)] {
        assert_eq!(bad.len(), a_text.len());
        assert_ne!(bad, a_text);
        second.type_line(&bad);
        let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
        assert!(refused.contains("not a letter, a digit") && refused.contains("still open"), "{bad}\n{}", second.shown());
        assert!(holds_no_pair(&b));
    }
    // The longest text and one byte more: the whole line is the text, and
    // rejected, not the valid text at its start. Without the `=` it is the
    // valid text, so the text rule ("That excludes `=`") is the only rule
    // broken, and the demo names it.
    second.type_line(&format!("{a_text}="));
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.contains("padding") && refused.contains("still open"), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // A line of 137 bytes, its line break the last: rejected, and nothing
    // of the next line is skipped with it.
    second.type_raw(&[&[b'X'; 136][..], b"\n"].concat());
    let refused = second.wait_for("payload rejected", wait);
    assert!(refused.is_some_and(|line| line.contains("still open")), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // The next line, the text with `=`, is a marker whose reason is fixed:
    // the text rule is the only rule it breaks (as above).
    second.type_line(&format!("{a_text}="));
    let marker = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(marker.contains("padding"), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // A line with no end yet: rejected once 137 bytes of it have come
    // (review C21).
    second.type_raw(&[b'X'; 137]);
    let refused = second.wait_for("payload rejected", wait);
    assert!(refused.is_some_and(|line| line.contains("still open")), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // The same line goes on, and ends with the valid text: not taken.
    second.type_raw(format!("{a_text}\n").as_bytes());
    second.type_line(&format!("{a_text}="));
    let marker = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(marker.contains("padding"), "{}", second.shown());
    assert!(holds_no_pair(&b));
    // The peer's ceremony is still open as its text is given (review C51).
    second.type_raw(format!("{}\r\n", offered(&peer)).as_bytes());
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert!(holds_a_pair(&b));
    drop(second);
    let _ = std::fs::remove_dir_all(b);
}

/// Spec 01, "Encodings", Text, the whole rule, through the demo's own
/// reader (standard input, then the `pair` loop and its dispatch), so that
/// no row of it is tested only below the CLI: "A receiver MUST reject the
/// text unless it decodes and re-encoding the decoded bytes reproduces the
/// input exactly. That excludes `=`, whitespace, characters outside the
/// alphabet and non-zero unused bits in the last character." One line of
/// each class of the unit test `the_text_rule_of_spec_01_is_kept_whole`,
/// typed in turn to one ceremony in one run: a byte outside the base64url
/// alphabet inserted; `=` padding as standard Base64 would add it; a
/// non-zero unused bit in the last character; an impossible length (4n + 1
/// characters: a valid text of 4n characters with one alphabet character
/// added, review C50); the standard alphabet's `+` and `/` for every `-` and
/// `_`; a tab inserted; a byte that is not UTF-8 inserted; one character
/// more, longer than any payload's text; and last, a non-zero unused bit in
/// a final group of three characters (two bits unused), where the first
/// unused-bits line ends in a group of two (four unused; review C52). The
/// test checks each breaks the text rule, or, canonical text of other
/// bytes, the length rule
/// ([`breaks_a_rule_of_text`]). Each is rejected once, for any reason (review
/// C48), nothing is stored, and the pairing stays open; then an exact text
/// pairs, once (review C49): the third peer's below, of 4n + 3 characters
/// (review C53).
///
/// Every line is a valid text with something added or changed, built so
/// that the obvious repair of that class (drop the byte outside the
/// alphabet, trim the padding, clear the unused bits, drop the lone last
/// character, read `+` and `/` as `-` and `_`, drop the whitespace, drop
/// what was not UTF-8, cut to the longest text) gives back exactly that
/// valid text, a payload's: a reader that repaired instead of rejecting
/// would pair, and fail the test. The test checks this of each line. The
/// valid text is the peer's, but for the impossible length: the peer's text
/// is 134 characters (4n + 2), which the unused-bits line needs, and one
/// character added to it makes 135 (4n + 3, the "too long" line), a
/// possible length. So that line is a second peer's text, 48 characters
/// (a payload with no hints, 36 bytes), with `A` added, as the review gives it.
/// The last unused-bits line is a third peer's text, 51 characters (4n +
/// 3), and that peer's exact text is the one that pairs at the end (review
/// C53). The first and second peers' payloads go to no ceremony; each
/// peer stays open, as the third does until its text is given (review C51).
#[test]
fn the_demo_keeps_the_whole_text_rule_at_its_own_reader() {
    let b = directory("text-rule-b");
    let wait = std::time::Duration::from_secs(10);
    let mut hints = [7u8; mdp::pairing::MAX_HINTS];
    hints[..3].copy_from_slice(&[0xfb, 0xff, 0xff]);
    let peer = mdp::pairing::Ceremony::start_v1(0, &hints).unwrap();
    let text = peer.payload_text().unwrap();
    assert_eq!((peer.payload().unwrap().len(), text.len()), (100, 134));
    assert_eq!(&text[48..52], "-___");
    assert_eq!(canonical_base64url(text.as_bytes()).as_deref(), Some(peer.payload().unwrap()));
    let head = text.strip_suffix('w').expect("0x07 ends in canonical Bw");
    let half = text.len() / 2;
    let inserted = |byte: u8| {
        let mut line = text.as_bytes().to_vec();
        line.insert(half, byte);
        line
    };
    let standard: String = text
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    // Review C50: a valid text of 4n characters, and so a second peer's.
    let short_peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    let short = short_peer.payload_text().unwrap();
    assert_eq!((short_peer.payload().unwrap().len(), short.len()), (36, 48));
    assert_eq!(canonical_base64url(short.as_bytes()).as_deref(), Some(short_peer.payload().unwrap()));
    // Review C52: the other unused-bits case. The peer's text ends in a
    // final group of two characters, four bits unused; a third peer's, of a
    // 38-byte payload whose hints end `fb ff`, in one of three, `-_8`, two
    // bits unused. `9` sets one of them and changes neither byte.
    let two_bit_peer = mdp::pairing::Ceremony::start_v1(0, &[0xfb, 0xff]).unwrap();
    let two_bit_text = two_bit_peer.payload_text().unwrap();
    assert_eq!((two_bit_peer.payload().unwrap().len(), two_bit_text.len() % 4), (38, 3));
    let two_bit_bad = format!("{}-_9", two_bit_text.strip_suffix("-_8").expect("fb ff ends in canonical -_8"));
    // Each line, and the valid text its class's obvious repair gives back.
    let bad: [(&str, Vec<u8>, &str); 9] = [
        ("outside the alphabet", inserted(b'*'), &text),
        ("padding", format!("{text}==").into_bytes(), &text),
        ("unused bits", format!("{head}x").into_bytes(), &text),
        ("impossible length", format!("{short}A").into_bytes(), &short),
        ("+ and /", standard.into_bytes(), &text),
        ("whitespace", inserted(b'\t'), &text),
        ("not UTF-8", inserted(0xff), &text),
        ("too long", format!("{text}A").into_bytes(), &text),
        ("unused bits", two_bit_bad.into_bytes(), &two_bit_text),
    ];
    // What a reader that repaired a line of each class, instead of
    // rejecting it, would make of it.
    let repaired = |class: &str, line: &[u8]| -> Vec<u8> {
        let kept = |keep: fn(&u8) -> bool| line.iter().copied().filter(keep).collect();
        match class {
            "outside the alphabet" => kept(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_'),
            "padding" => line[..line.len() - line.iter().rev().take_while(|&&c| c == b'=').count()].to_vec(),
            "unused bits" => base64url(&whole_bytes_of_base64url(line).unwrap()).into_bytes(),
            "impossible length" => line[..line.len() - usize::from(line.len() % 4 == 1)].to_vec(),
            "+ and /" => line.iter().map(|&c| if c == b'+' { b'-' } else if c == b'/' { b'_' } else { c }).collect(),
            "whitespace" => kept(|c| !c.is_ascii_whitespace()),
            "not UTF-8" => String::from_utf8_lossy(line).replace('\u{fffd}', "").into_bytes(),
            "too long" => line[..line.len().min(134)].to_vec(),
            _ => unreachable!("{class}"),
        }
    };
    for (class, line, valid) in &bad {
        assert!(breaks_a_rule_of_text(line), "{class}");
        assert!(!line.contains(&b'\n') && !line.contains(&b'\r'), "{class}");
        assert!(!breaks_a_rule_of_text(valid.as_bytes()), "{class}");
        assert_eq!(repaired(class, line), valid.as_bytes(), "{class}");
    }
    let mut second = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(second.wait_for("Paste the peer's payload", wait).is_some(), "{}", second.shown());
    let rejections = |running: &Running| running.seen.iter().filter(|line| line.starts_with("payload rejected")).count();
    for (at, (class, line, _)) in bad.iter().enumerate() {
        let ending: &[u8] = if at % 2 == 0 { b"\r\n" } else { b"\n" };
        second.type_raw(&[&line[..], ending].concat());
        let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
        assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{class}\n{}", second.shown());
        // The prompt that follows this line's rejection, and no second
        // rejection before it: one line, one rejection.
        assert!(second.wait_for("Paste the peer's payload again", wait).is_some(), "{class}\n{}", second.shown());
        assert_eq!(rejections(&second), at + 1, "{class}\n{}", second.shown());
        assert!(holds_no_pair(&b), "{class}");
    }
    // The exact text that pairs is the third peer's, 51 characters, whose
    // last group is three characters: a valid text of that form is taken
    // (review C53). The 134-character text, whose last group is two, pairs in
    // `the_demo_reads_no_more_of_a_typed_line_than_a_payload_needs`. The
    // third peer's ceremony is still open as its text is given (review C51).
    second.type_raw(format!("{}\r\n", offered(&two_bit_peer)).as_bytes());
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert_eq!(rejections(&second), bad.len(), "{}", second.shown());
    assert!(holds_a_pair(&b));
    drop(second);
    let _ = std::fs::remove_dir_all(b);
}

/// A ceremony of this test's own, never completed, with the longest
/// payload, `36 + 64` bytes (spec 01, `MAX_HINTS`), whose text is 134
/// characters. Its payload is for one other ceremony only, and is taken
/// from it, open, when it is given (review C51).
fn longest_peer() -> mdp::pairing::Ceremony {
    let peer = mdp::pairing::Ceremony::start_v1(0, &[7; mdp::pairing::MAX_HINTS]).unwrap();
    assert_eq!((peer.payload().unwrap().len(), offered(&peer).len()), (100, 134));
    peer
}

/// The longest payload is accepted, and one byte more is not: its text
/// typed with `\n` or with nothing at the end of input pairs (with `\r\n`:
/// the test above); a payload file of the first 99 bytes of a longest
/// payload is rejected and the pairing stays open, and that payload's text
/// then pairs (review C46); a payload file of the 100 bytes
/// pairs, and one of 101 bytes, those and one more, is rejected, nothing is
/// stored, and the pairing stays open (spec 01, "Pairing payload" and check
/// 7; spec 06, "A pairing payload on a file"). Each payload goes to one
/// ceremony only.
#[test]
fn the_demo_takes_the_longest_payload_and_no_more() {
    let files = directory("longest-x");
    std::fs::create_dir_all(&files).unwrap();
    let paired = |output: &Output, dir: &std::path::Path| {
        let shown = text(&output.stdout);
        assert!(output.status.success(), "{shown}\n{}", text(&output.stderr));
        assert!(shown.lines().any(|line| line.starts_with("event: paired peer=1 ")), "{shown}");
        assert!(reports_one_pair(shown.lines(), Form::Text), "{shown}");
        assert!(!shown.lines().any(|line| line.starts_with("payload rejected")), "{shown}");
        assert!(holds_a_pair(dir), "{shown}");
    };
    let pair = |dir: &PathBuf, more: &[&str], input: &str| {
        let mut arguments = vec!["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"];
        arguments.extend_from_slice(more);
        demo_with(&arguments, input)
    };
    // Typed, ended by `\n`, then with no line break at the end of input.
    for (name, end) in [("longest-lf", "\n"), ("longest-eof", "")] {
        let dir = directory(name);
        let peer = longest_peer();
        paired(&pair(&dir, &[], &format!("{}{end}", offered(&peer))), &dir);
        let _ = std::fs::remove_dir_all(dir);
    }
    // A file of the first 99 of a longest payload's 100 bytes, whose last
    // hint byte is zero: rejected, nothing is stored, and the pairing stays
    // open; then the same payload's text, typed, pairs (spec 06: "It ends
    // where the file ends"; spec 01 check 7, "a truncated payload"). A
    // reader that filled a short read with zeros up to the declared length
    // would hand over the valid payload (review C46). The cut breaks spec
    // 01's length rule by construction (its `L` is still 64), checked here
    // by the test's own rule, and no other rule: every byte it holds is the
    // valid payload's, so the reason is the length whatever order the checks
    // run in. Every cut, of payloads like this one and others: the unit test
    // `a_payload_file_cut_short_is_rejected_at_every_length`.
    {
        let (dir, file) = (directory("truncated-file"), files.join("truncated.payload"));
        let peer = mdp::pairing::Ceremony::start_v1(0, &[0; mdp::pairing::MAX_HINTS]).unwrap();
        let bytes = peer.payload().unwrap();
        assert_eq!((bytes.len(), bytes.last()), (100, Some(&0)));
        assert!(!breaks_the_length_rule(bytes) && breaks_the_length_rule(&bytes[..99]));
        write_whole(&file, &bytes[..99]);
        let mut receiver = Running::start(&["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", file.to_str().unwrap()]);
        let wait = std::time::Duration::from_secs(10);
        let refused = receiver.wait_for("payload rejected", wait).unwrap_or_default();
        assert!(refused.contains("length") && refused.ends_with("Nothing was stored; this pairing is still open."), "{}", receiver.shown());
        assert!(holds_no_pair(&dir));
        receiver.type_line(&offered(&peer));
        assert!(exited_ok(&mut receiver.child, wait), "{}", receiver.shown());
        assert!(receiver.reported_one_pair(wait) && holds_a_pair(&dir), "{}", receiver.shown());
        let rejections = receiver.seen.iter().filter(|line| line.starts_with("payload rejected")).count();
        assert_eq!(rejections, 1, "{}", receiver.shown());
        drop(receiver);
        let _ = std::fs::remove_dir_all(dir);
    }
    // A file of the 100 bytes, named as the packet file of
    // `the_demo_pairs_through_files_and_carries_a_file` is, and dated long
    // ago (2000-01-01): the bytes decide, not the name or the timestamps
    // (spec 06: "the endpoint never guesses which one a file is for"; rule
    // 3; review C59). This is valid payload bytes under a packet's name, not
    // a packet that is also a valid payload. With nothing on standard input,
    // the file is the only payload the run is given, so its pairing is the
    // file's: a reader that passed over such a file without a word would
    // reach the end of input and fail (review C63). The file is left as it
    // was (spec 06, rule 8).
    let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400 * 10_957);
    let only = directory("dated-file-only");
    let only_peer = longest_peer();
    let only_file = files.join("file-only").join("datagram");
    std::fs::create_dir_all(only_file.parent().unwrap()).unwrap();
    write_whole(&only_file, only_peer.payload().unwrap());
    std::fs::File::options().write(true).open(&only_file).unwrap().set_modified(long_ago).unwrap();
    paired(&pair(&only, &["--payload-in", only_file.to_str().unwrap()], ""), &only);
    assert_eq!(std::fs::read(&only_file).unwrap(), only_peer.payload().unwrap());
    assert_eq!(std::fs::metadata(&only_file).unwrap().modified().unwrap(), long_ago);
    std::fs::remove_dir_all(only).unwrap();
    // The same kind of file while a valid text of another ceremony, open, is
    // already waiting on standard input: the ceremony makes one pair record
    // and no other (spec 01, "A ceremony MUST produce at most one pair
    // record, including when two payloads arrive at once"; review C55):
    // `paired` checks the run's whole output, its exit and its one stored
    // pair. Which of the two it took this run does not show (the control
    // above shows the file is taken; review C63); that there is one is what
    // this shows.
    let (dir, file) = (directory("longest-file"), files.join("datagram"));
    let peer = longest_peer();
    write_whole(&file, peer.payload().unwrap());
    std::fs::File::options().write(true).open(&file).unwrap().set_modified(long_ago).unwrap();
    let other = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    paired(&pair(&dir, &["--payload-in", file.to_str().unwrap()], &format!("{}\n", offered(&other))), &dir);
    assert_eq!(std::fs::read(&file).unwrap(), peer.payload().unwrap());
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), long_ago);
    assert!(other.is_open());
    let _ = std::fs::remove_dir_all(dir);
    // A file of 101 bytes: rejected; then the input ends, so the pairing
    // fails with the ordinary error exit, and nothing is stored. The valid
    // payload is whole before the byte added: the length rule is the only
    // rule broken, and the reason.
    let (dir, file) = (directory("longer-file"), files.join("longer.payload"));
    let peer = longest_peer();
    write_whole(&file, &[peer.payload().unwrap(), &[0]].concat());
    let output = pair(&dir, &["--payload-in", file.to_str().unwrap()], "");
    let shown = text(&output.stdout);
    let refused: Vec<&str> = shown.lines().filter(|line| line.starts_with("payload rejected")).collect();
    assert!(refused.len() == 1 && refused[0].contains("length") && refused[0].contains("still open"), "{shown}");
    assert_eq!(output.status.code(), Some(1), "{shown}\n{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("no payload was given"), "{}", text(&output.stderr));
    assert!(reports_no_pair(shown.lines()), "{shown}");
    assert!(holds_no_pair(&dir));
    for dir in [dir, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A ceremony of the test's own whose payload says `version_max` and `caps`
/// as given, one hint byte, `fb`, which is no address kind of spec 04 (so
/// one a receiver must not reject for its content, and must hash as it
/// came: a reader that zeroed it, keeping `L`, would make a record the peer
/// does not share; review C65), and a key no one else holds: spec 01 lets a
/// receiver see a higher `version_max` and reserved `caps` bits, but the
/// core's `start` makes neither, so the core's `from_test_inputs` builds it
/// (it exists under `cfg(any(test, feature = "test-vectors"))`; this
/// package's dev-dependency on itself turns that feature on for every test
/// build, as for `tests/pairing.rs`; review C62). Its secret is 32 bytes
/// drawn from the operating system's random source for this ceremony alone,
/// not taken from any other ceremony: spec 01, "`E`: a fresh X25519 public
/// key, generated for this ceremony and used for nothing else" (review C70).
fn a_peer_saying(version_max: u8, caps: u8) -> mdp::pairing::Ceremony {
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).unwrap();
    let peer = mdp::pairing::Ceremony::from_test_inputs(secret, version_max, caps, &[0xfb]);
    let payload = peer.payload().unwrap();
    assert_eq!((&payload[..2], &payload[34..]), (&[version_max, caps][..], &[0, 1, 0xfb][..]));
    peer
}

/// A datagram of `data` sealed for a file under `record`, as the peer that
/// holds that record seals it (spec 06, "Writing"): by an endpoint of the
/// test's own whose store is `dir`, as peer 1.
fn sealed_under(record: mdp::pairing::PairRecord, dir: &std::path::Path, data: &[u8]) -> Vec<u8> {
    use mdp::endpoint::{Endpoint, Options, PeerId};
    let options = Options {
        handshake: mdp::handshake::Config::new(std::time::Duration::from_secs(10), std::time::Duration::from_secs(60)).unwrap(),
        persist_last_address: false,
        persist_introductions: false,
        services: mdp::rendezvous::Services::default(),
        local: mdp::address::LocalNetwork::new(),
        bearers: mdp::address::Bearers::NONE,
    };
    let now = std::time::Duration::from_secs(86_400);
    let (mut endpoint, refused) = Endpoint::start(mdp::store::FileStore::open(dir).unwrap(), options, now).unwrap();
    assert!(refused.is_empty());
    endpoint.add_pair(PeerId(1), record, now).unwrap();
    endpoint.send_file(PeerId(1), data, now).unwrap()
}

/// Spec 01, "Pairing payload", computed here and not by the core: `E` is
/// canonical unless its high bit is set or its little-endian value is
/// `2^255 - 19` or more.
fn is_canonical_key(key: &[u8]) -> bool {
    let at_or_above_p = key[31] == 0x7f && key[1..31].iter().all(|&b| b == 0xff) && key[0] >= 0xed;
    key[31] & 0x80 == 0 && !at_or_above_p
}

/// What the demo hands the core is what it was given, byte for byte, so the
/// verdicts below are the core's and a change on the way would show (review
/// C60). Spec 01 check 6: "A higher peer `version_max` is accepted when the
/// minimum is supported. An unsupported minimum, including `version_max` 0,
/// is rejected. No pairing is retried automatically at a lower version."
/// Check 9: "A payload with `caps` bits 3 to 7 set is accepted ... and those
/// bits enter the transcript as received" ("Reserved `caps` bits are hashed
/// as received, never cleared first"). Check 7: "`E` with the high bit set;
/// `E` at or above `2^255 - 19`; `E` equal to the receiver's own; an `E`
/// that gives an all-zero `K`" and "`hints` of 65 bytes" are each rejected
/// and store nothing.
///
/// B is given as its `--payload-in` file the payload of a peer P with
/// `version_max` 0: rejected, nothing stored, the pairing open, and no
/// other ceremony started (B shows its one payload once). Then, typed, the
/// same `version_max` 0 payload (review C72) and one line of each of the
/// check 7 cases, the all-zero `K` both from `E` = 0 and from the nonzero
/// small-order `E` = 1 (review C71): each rejected, nothing stored; and
/// the `hints` of 65 bytes once more, as a `--payload-in` file of another
/// run, whose bytes reach the core as they are (typed, the text is too long
/// to be decoded at all; review C66). Then P's own text, `version_max` 2,
/// `caps` bits 3 to 7 set and its one hint byte `fb`: paired. P
/// completes the same pairing with B's payload (version 1), and a datagram
/// P's record seals opens at B: the two records agree, so B hashed P's
/// payload as P sent it (a `version_max`, a `caps` bit or a hint byte
/// changed on the way changes `PS`: spec 01, "Deriving the pair record";
/// review C65). C, given a peer Q's payload of the same kind as its
/// `--payload-in` file, the same.
///
/// The lines are built so that the obvious change a reader might make on
/// the way gives a payload the core accepts: `version_max` 0 raised to 1;
/// the high bit of P's `E` cleared, which gives P's payload; `2^255 - 10`
/// reduced, which gives 9, the base point (as would 0 or 1 taken for an
/// absent key). The test checks this of each, by structure where the
/// payload is built from a peer's: no ceremony but the one it is given to
/// completes on a peer's key (review C77). Each payload goes to one
/// ceremony only, while its ceremony is open, and every key is used by one
/// ceremony of a peer: P's by P's, the 65-hint file's by an endpoint of its
/// own (review C70). The key cases of check 7 are given as `--payload-in`
/// files too, each to a demo of its own, which pairs afterwards with the
/// text of the fresh ceremony whose key was changed (review C79). Each
/// receiver of a datagram, with only the hint `fb` and nothing from the
/// network, shows no address for its peer (review C80).
#[test]
fn the_demo_hands_the_peer_payload_to_the_core_as_it_came() {
    let (b, c, files) = (directory("as-came-b"), directory("as-came-c"), directory("as-came-x"));
    std::fs::create_dir_all(&files).unwrap();
    let wait = std::time::Duration::from_secs(10);
    let path = |p: &PathBuf| p.to_str().unwrap().to_string();
    let reserved = 0b1111_1000;
    let mut p = a_peer_saying(2, reserved);
    let p_bytes = p.payload().unwrap().to_vec();
    let with_key = |key: &[u8]| [&[1, 0][..], key, &[0, 0]].concat();
    // Raised to 1, `version_max` 0 would be supported: the raised payload is
    // P's with only its `version_max` lowered from 2 to 1, of a length the
    // rule allows. A check of structure, not a pairing completed on P's key
    // by another ceremony (review C77).
    let zero = [&[0][..], &p_bytes[1..]].concat();
    let raised = [&[1][..], &zero[1..]].concat();
    assert_eq!(raised[0], 1);
    assert_eq!(&raised[1..], &p_bytes[1..]);
    assert!(!breaks_the_length_rule(&raised));
    let (zero_file, b_file) = (files.join("zero.payload"), files.join("b.payload"));
    write_whole(&zero_file, &zero);
    let mut second = Running::start(&["pair", &path(&b), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", &path(&b_file), "--payload-in", &path(&zero_file)]);
    let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
    assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{}", second.shown());
    assert!(second.wait_for("Paste the peer's payload", wait).is_some(), "{}", second.shown());
    assert!(holds_no_pair(&b));
    let b_bytes = std::fs::read(&b_file).unwrap();
    assert_eq!(b_bytes[0], 1);
    // Check 7's cases, each a payload the test checks breaks that rule.
    assert!(is_canonical_key(&p_bytes[2..34]));
    let mut high = p_bytes.clone();
    high[33] |= 0x80;
    let mut above = [0xff; 32];
    (above[0], above[31]) = (0xf6, 0x7f);
    let mut nine = [0; 32];
    nine[0] = 9;
    assert!(!is_canonical_key(&high[2..34]) && !is_canonical_key(&above) && is_canonical_key(&nine));
    assert!(mdp::pairing::Ceremony::start_v1(0, &[]).unwrap().complete(&with_key(&nine)).is_ok());
    // A key that is not zero and gives an all-zero `K` all the same: `u` = 1,
    // canonical, a point of small order, whose X25519 product with any
    // secret is all zero (checked here with a secret of the test's own). A
    // reader that took it for an absent key and put the base point in its
    // place would pair (review C71).
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut scalar = [0u8; 32];
    getrandom::getrandom(&mut scalar).unwrap();
    assert!(is_canonical_key(&one) && x25519_dalek::x25519(scalar, one) == [0; 32]);
    let long_hints = [&p_bytes[..34], &[0, 65][..], &[7; 65]].concat();
    // `L` = 65 and 65 hint bytes, 101 bytes, all a `--payload-in` file's
    // reader takes: given as a file, rejected, nothing stored, the run's
    // input then ends. Cut to 64 hint bytes with `L` said to be 64, it would
    // be accepted (review C66): the cut payload is the filer's first 34
    // bytes, `L` = 64 and 64 hint bytes, of a length the rule allows; a
    // check of structure, not a pairing completed on the filer's key (review
    // C77). The file is another endpoint's, so its key is not P's (review
    // C70).
    let filer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    let long_filed = [&filer.payload().unwrap()[..34], &[0, 65][..], &[7; 65]].concat();
    assert_eq!(long_filed.len(), 101);
    let cut = [&long_filed[..34], &[0, 64][..], &long_filed[36..100]].concat();
    assert_eq!(&cut[..34], &filer.payload().unwrap()[..34]);
    assert_eq!(&cut[34..36], &[0, 64]);
    assert_eq!(&cut[36..], &[7; 64]);
    assert!(!breaks_the_length_rule(&cut));
    let (long_dir, long_file) = (directory("as-came-65-file"), files.join("65.payload"));
    write_whole(&long_file, &long_filed);
    let r = demo(&["pair", &path(&long_dir), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", &path(&long_file)]);
    let shown = text(&r.stdout);
    assert_eq!(r.status.code(), Some(1), "{shown}");
    assert!(shown.lines().any(|s| s.starts_with("payload rejected") && s.ends_with("still open.")), "{shown}");
    assert!(reports_no_pair(shown.lines()) && holds_no_pair(&long_dir), "{shown}");
    std::fs::remove_dir_all(long_dir).unwrap();
    // The unsupported minimum typed as well as filed: the text dispatch is
    // another path to the core (review C72). The demo's own `version_max` is
    // 1, so the minimum is 0 or 1 whatever the peer says: `version_max` 0 is
    // the only unsupported minimum a peer can bring about.
    let lines = [
        ("typed version_max 0", zero.clone()),
        ("E with the high bit set", high),
        ("E at or above 2^255 - 19", with_key(&above)),
        ("E equal to the receiver's own", with_key(&b_bytes[2..34])),
        ("an E that gives an all-zero K", with_key(&[0; 32])),
        ("a nonzero E giving an all-zero K", with_key(&one)),
        ("hints of 65 bytes", long_hints),
    ];
    // The key cases given as a `--payload-in` file, which reaches the core
    // by its own arm, not the text's (review C79): each in the payload of a
    // fresh ceremony of the test's own, its `E` changed, given to a new demo
    // that has written its own payload before the file is given, so that
    // its own key is its own. Rejected, nothing stored, the pairing open:
    // the fresh ceremony's own text then pairs.
    for i in 0..5 {
        let dir = directory(&format!("as-came-bad-key-{i}"));
        let input = files.join(format!("bad-key-{i}"));
        let (mut r, own) = a_peer(&dir, &["--payload-in", input.to_str().unwrap()]);
        let fresh = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
        let mut bad = fresh.payload().unwrap().to_vec();
        match i {
            0 => bad[33] |= 0x80,
            1 => bad[2..34].copy_from_slice(&above),
            2 => bad[2..34].copy_from_slice(&from_base64url(&own)[2..34]),
            3 => bad[2..34].fill(0),
            _ => bad[2..34].copy_from_slice(&one),
        }
        write_whole(&input, &bad);
        assert!(r.wait_for("payload rejected", wait).is_some(), "{i}: {}", r.shown());
        assert!(holds_no_pair(&dir), "{i}");
        r.type_line(&offered(&fresh));
        assert!(exited_ok(&mut r.child, wait) && r.reported_one_pair(wait), "{i}: {}", r.shown());
        assert!(holds_a_pair(&dir), "{i}");
        drop(r);
        std::fs::remove_dir_all(dir).unwrap();
    }
    for (case, line) in &lines {
        second.type_line(&base64url(line));
        let refused = second.wait_for("payload rejected", wait).unwrap_or_default();
        assert!(refused.ends_with("Nothing was stored; this pairing is still open."), "{case}\n{}", second.shown());
        assert!(holds_no_pair(&b), "{case}");
    }
    // P's own payload, `version_max` 2 and bits 3 to 7 set: paired.
    second.type_line(&offered(&p));
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    assert!(holds_a_pair(&b));
    assert_eq!(second.seen.iter().filter(|line| line.starts_with("payload: ")).count(), 1, "{}", second.shown());
    assert_eq!(std::fs::read(&b_file).unwrap(), b_bytes);
    drop(second);
    // C, given Q's payload as its `--payload-in` file: paired at once.
    let mut q = a_peer_saying(2, reserved | 0b0000_0011);
    let (q_file, c_file) = (files.join("q.payload"), files.join("c.payload"));
    write_whole(&q_file, q.payload().unwrap());
    let output = demo_with(&["pair", &path(&c), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", &path(&c_file), "--payload-in", &path(&q_file)], "");
    let shown = text(&output.stdout);
    assert!(output.status.success() && reports_one_pair(shown.lines(), Form::Text) && holds_a_pair(&c), "{shown}");
    // Each peer completes the same pairing with the demo's payload, at
    // version 1, and seals a datagram the demo opens.
    for (peer, name, dir, own_file, data) in [(&mut p, "from-p", &b, &b_file, "as typed"), (&mut q, "from-q", &c, &c_file, "as filed")] {
        let record = peer.complete(&std::fs::read(own_file).unwrap()).unwrap();
        assert_eq!(record.version(), 1);
        mdp::file::write(&files.join(name), &sealed_under(record, &files.join(format!("{name}-store")), data.as_bytes())).unwrap();
        let output = demo_with_in(&["run", dir.to_str().unwrap()], &format!("/status\n/file-in {name}\n/quit\n"), &files);
        let shown = text(&output.stdout);
        assert!(output.status.success(), "{shown}");
        // The hint `fb`, which the addresses spec cannot parse, is ignored:
        // no address is installed for it (spec 01, "a hint the addresses spec
        // cannot parse is ignored"; review C80). Neither receiver has had
        // anything from the network.
        assert!(shown.lines().any(|s| s.starts_with("peer 1 ") && s.contains("current address none, 0 candidate(s),")), "{shown}");
        assert!(shown.lines().any(|line| line == format!("event: file_read path={name} result=opened")), "{shown}");
        let delivered = format!("event: delivered peer=1 len={} hex={} via=file", data.len(), hex::encode(data));
        assert!(shown.lines().any(|line| line == delivered), "{shown}");
    }
    for dir in [b, c, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// At the end of input, a last line with no line break is still a line:
/// its text is taken as it is, so a lone `\r` there is part of it and is
/// rejected (then the input has ended, so the pairing fails, with the
/// ordinary error exit, and nothing is stored), and an exact text there
/// completes the pairing. Each payload is given to one ceremony only.
///
/// A ceremony started after an earlier one was ended draws a new key (spec
/// 01 check 3): B, whose ceremony the end of input ended, starts another in
/// the same directory, ended the same way, and the two payloads it wrote,
/// each the one its run printed, differ in `E`. What each ceremony wrote to
/// storage is the pair record and nothing else, or nothing at all (check
/// 13): the names in B's directory are those `run` leaves in a new directory
/// where no ceremony ran (the remembered address and the store's own files),
/// and C's are those and `pair-1.state`, each checked as soon as the
/// ceremony has ended, before anything else runs there (review C32). And
/// the content of every file there but the pair record is what it must be,
/// so that nothing of the ceremony is kept in a file the directory already
/// had (review C44): `bind` exactly the address given, `port` exactly the
/// port that run reported it bound, in decimal (review C45), `lock` (the
/// store's lock) empty, and no other file;
/// none of them holds 16 bytes in a row of any payload of that ceremony, or
/// 16 characters in a row of its text; and the pair record does not end
/// with either payload of C's ceremony (review C85). A run whose pairing
/// failed reports no pair; the one that paired, one, once.
#[test]
fn the_demo_takes_the_last_typed_line_as_it_is_at_the_end_of_input() {
    let (a, b, c, d) = (directory("last-line-a"), directory("last-line-b"), directory("last-line-c"), directory("last-line-d"));
    let (base, files) = (directory("last-line-base"), directory("last-line-x"));
    std::fs::create_dir_all(&files).unwrap();
    let (ended_one, ended_two) = (files.join("b-one.payload"), files.join("b-two.payload"));
    let (mut first, a_text) = a_peer(&a, &[]);
    let (mut fourth, d_text) = a_peer(&d, &[]);
    let empty = demo(&["run", base.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(!empty.status.success() && text(&empty.stderr).contains("no pairs here yet"), "{}", text(&empty.stderr));
    let names = |dir: &std::path::Path| {
        let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    };
    let before = names(&base);
    assert!(!before.iter().any(|name| name.starts_with("pair-")), "{before:?}");
    // Spec 01: "Once a ceremony ends, an endpoint MUST NOT keep anything
    // from it in persistent storage except the pair record".
    // `reported` is the standard output of the run that last used `dir`:
    // `bind` and `port` must hold exactly the address it was given and the
    // port it reported it bound, on its one `bound` line, not merely a value
    // of the right form (review C45).
    let keeps_nothing_of = |dir: &std::path::Path, reported: &str, payloads: &[&[u8]]| {
        let bound: Vec<std::net::SocketAddr> = reported
            .lines()
            .filter_map(|line| line.strip_prefix("bound "))
            .map(|addr| addr.parse().unwrap_or_else(|_| panic!("{addr}: {reported}")))
            .collect();
        assert!(bound.len() == 1 && bound[0].ip() == std::net::Ipv4Addr::LOCALHOST && bound[0].port() != 0, "{reported}");
        let port = bound[0].port().to_string().into_bytes();
        assert!(["bind", "port"].iter().all(|kept| names(dir).iter().any(|name| name == kept)), "{:?}", names(dir));
        for name in names(dir).into_iter().filter(|name| name != "pair-1.state") {
            let bytes = std::fs::read(dir.join(&name)).unwrap();
            let shown = format!("{name} in {}: {:?}", dir.display(), String::from_utf8_lossy(&bytes));
            match name.as_str() {
                "bind" => assert_eq!(bytes, b"127.0.0.1", "{shown}"),
                "port" => assert_eq!(bytes, port, "{shown}, bound {}", bound[0]),
                "lock" => assert!(bytes.is_empty(), "{shown}"),
                "address.key" => assert_eq!(bytes.len(), 32, "{shown}"),
                _ => panic!("a file the demo does not leave: {shown}"),
            }
            for payload in payloads {
                let (raw, typed) = (payload.to_vec(), base64url(payload).into_bytes());
                for piece in raw.windows(16).chain(typed.windows(16)) {
                    assert!(!bytes.windows(16).any(|window| window == piece), "{shown} holds a piece of {payload:?}");
                }
            }
        }
    };
    keeps_nothing_of(&base, &text(&empty.stdout), &[]);
    let a_bytes = from_base64url(&a_text);
    let output = demo_with(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", ended_one.to_str().unwrap()], &format!("{a_text}\r"));
    let shown = text(&output.stdout);
    assert!(shown.lines().any(|line| line.starts_with("payload rejected") && line.contains("still open")), "{shown}");
    assert_eq!(output.status.code(), Some(1), "{shown}\n{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("no payload was given"), "{}", text(&output.stderr));
    assert!(reports_no_pair(shown.lines()), "{shown}");
    assert_eq!(names(&b), before, "extra storage after B's first ceremony ended");
    let b_one = std::fs::read(&ended_one).unwrap();
    keeps_nothing_of(&b, &shown, &[&a_bytes, &b_one]);
    let again = demo_with(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", ended_two.to_str().unwrap()], "");
    assert_eq!(again.status.code(), Some(1), "{}\n{}", text(&again.stdout), text(&again.stderr));
    assert!(reports_no_pair(text(&again.stdout).lines()), "{}", text(&again.stdout));
    assert_eq!(names(&b), before, "extra storage after B's second ceremony ended");
    keeps_nothing_of(&b, &text(&again.stdout), &[&a_bytes, &b_one, &std::fs::read(&ended_two).unwrap()]);
    let mut keys = Vec::new();
    for (run, file) in [(&output, &ended_one), (&again, &ended_two)] {
        let (shown, bytes) = (text(&run.stdout), std::fs::read(file).unwrap());
        assert!(shows_payload(shown.lines(), &bytes), "{shown}");
        keys.push(bytes[2..34].to_vec());
    }
    assert_ne!(keys[0], keys[1], "B repeated its public key after its ceremony was ended");
    let output = demo_with(&["pair", c.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"], &d_text);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}\n{}", text(&output.stderr));
    assert!(shown.lines().any(|line| line.starts_with("event: paired peer=1 ")), "{shown}");
    assert!(reports_one_pair(shown.lines(), Form::Text), "{shown}");
    assert!(!shown.lines().any(|line| line.starts_with("payload rejected")), "{shown}");
    assert!(holds_a_pair(&c));
    let mut after = [&before[..], &["address.key".to_string(), "pair-1.state".to_string()]].concat();
    after.sort();
    after.dedup();
    assert_eq!(names(&c), after);
    let c_text = shown.lines().find_map(|line| line.strip_prefix("payload: ")).unwrap_or_else(|| panic!("{shown}"));
    // Nor is either payload of the ceremony appended to the pair record
    // (review C85). Only this mutation is checked; what the record itself
    // holds is the core's (spec 01, "Pair record").
    let state = std::fs::read(c.join("pair-1.state")).unwrap();
    for payload in [from_base64url(&d_text), from_base64url(c_text)] {
        assert!(!state.ends_with(&payload), "ceremony payload appended to stored pair");
    }
    keeps_nothing_of(&c, &shown, &[&from_base64url(&d_text), &from_base64url(c_text)]);
    // A's and D's ceremonies were open all the while B and C took their
    // payloads (review C51).
    assert!(first.offering() && fourth.offering(), "{}\n{}", first.shown(), fourth.shown());
    drop((first, fourth));
    for dir in [a, b, c, d, base, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Every field of the `paired` event, in its JSON form: a second pairing
/// in a directory that holds peer 1 stores peer 2 and reports that handle,
/// the side spec 01 gives it from the two `E` values, its name and its
/// time, once, on a line that is exactly the JSON the demo writes. Each
/// payload goes to one ceremony only (review C27, C28). Pair 1 still works
/// after pair 2 is made: a datagram its peer seals to a file under it opens
/// as peer 1's (review C29). Pair 2 works under its own handle: the second
/// peer, E, is a demo of its own, given C's payload; a datagram E seals to a
/// file opens at C as peer 2's, and one C seals to its peer 2 opens at E as
/// from E's peer 1, C (review C30). C's directory is named with the words
/// of a JSON `paired` event, which both its `paired:` sentences print: in
/// either form, only the event's own line counts as one (review C34).
#[test]
fn the_demo_reports_every_field_of_a_second_pair() {
    let c = directory(&format!("second-c-{LOOKALIKE}"));
    let (d, e, files) = (directory("second-d"), directory("second-e"), directory("second-x"));
    std::fs::create_dir_all(&files).unwrap();
    let wait = std::time::Duration::from_secs(10);
    let (mut fourth, d_text) = a_peer(&d, &[]);
    let first_payload = files.join("c-first.payload");
    let output = demo_with(&["pair", c.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", first_payload.to_str().unwrap()], &d_text);
    let shown = text(&output.stdout);
    assert!(output.status.success() && holds_a_pair(&c), "{shown}\n{}", text(&output.stderr));
    assert!(reports_one_pair(shown.lines(), Form::Text), "{shown}");
    // D's ceremony was open all the while C took its payload (review C51).
    assert!(fourth.offering(), "{}", fourth.shown());
    // D completes the same pairing with C's payload, given to D only: C's
    // ceremony has ended by storing the record of this same pairing, made
    // from D's payload (spec 01, "Ceremony": "The order does not matter").
    let c_text = shown.lines().find_map(|line| line.strip_prefix("payload: ")).unwrap_or_else(|| panic!("{shown}"));
    let first_bytes = std::fs::read(&first_payload).unwrap();
    assert_eq!(base64url(&first_bytes), c_text);
    assert!(shows_payload(shown.lines(), &first_bytes), "{shown}");
    fourth.type_line(c_text);
    assert!(fourth.wait_for("event: paired peer=1", wait).is_some(), "{}", fourth.shown());
    assert!(exited_ok(&mut fourth.child, wait), "{}", fourth.shown());
    assert!(fourth.reported_one_pair(wait), "{}", fourth.shown());
    assert!(holds_a_pair(&d));
    let peer_file = files.join("e.payload");
    let (mut fifth, peer_text) = a_peer(&e, &["--payload-out", peer_file.to_str().unwrap()]);
    let own = files.join("c.payload");
    let arguments = ["pair", c.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--events", "json", "--payload-out", own.to_str().unwrap()];
    let output = demo_with(&arguments, &peer_text);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}\n{}", text(&output.stderr));
    assert!(reports_one_pair(shown.lines(), Form::Json), "{shown}");
    let mut states: Vec<String> = pair_entries(&c).into_iter().filter(|name| name.ends_with(".state")).collect();
    states.sort();
    assert_eq!(states, ["pair-1.state", "pair-2.state"], "{shown}");
    // E's ceremony was open all the while C took its payload (review C51).
    assert!(fifth.offering(), "{}", fifth.shown());
    // E has written its payload file once it asks for C's payload.
    assert!(fifth.wait_for("Paste the peer's payload", wait).is_some(), "{}", fifth.shown());
    let (own, theirs) = (std::fs::read(&own).unwrap(), std::fs::read(&peer_file).unwrap());
    assert_eq!(base64url(&theirs), peer_text);
    // E completes the same pairing with C's payload, given to E only, the
    // other half of the pairing C has stored.
    fifth.type_line(&base64url(&own));
    assert!(fifth.wait_for("event: paired peer=1", wait).is_some(), "{}", fifth.shown());
    assert!(exited_ok(&mut fifth.child, wait), "{}", fifth.shown());
    assert!(fifth.reported_one_pair(wait), "{}", fifth.shown());
    assert!(shows_payload(fifth.seen.iter().map(String::as_str), &theirs), "{}", fifth.shown());
    assert!(holds_a_pair(&e));
    // The file holds the payload this run printed, so its `E` is C's own.
    assert!(shows_payload(shown.lines(), &own), "{shown}");
    // Each JSON event below is checked as a whole line, exactly: its time is
    // the demo's `{:.3}` of the seconds since it started, digits, a point
    // and three digits, with no sign and no leading zero, so a JSON number
    // (review C28, C38).
    let seconds = |t: &str| {
        t.split_once('.').is_some_and(|(whole, part)| {
            !whole.is_empty()
                && (whole == "0" || !whole.starts_with('0'))
                && part.len() == 3
                && whole.bytes().chain(part.bytes()).all(|b| b.is_ascii_digit())
        })
    };
    // So does its JSON `payload` event, exactly once (review C37).
    let suffix = format!(r#","ev":"payload","text":"{}"}}"#, base64url(&own));
    let events: Vec<&str> = shown.lines().filter(|line| line.starts_with(r#"{"t":"#) && line.contains(r#","ev":"payload""#)).collect();
    let time = events.first().and_then(|line| line.strip_prefix(r#"{"t":"#)?.strip_suffix(suffix.as_str()));
    assert!(events.len() == 1 && time.is_some_and(seconds), "{shown}");
    // Spec 01, "Ceremony": a fresh `(e, E)` for every ceremony. C's second
    // payload has another `E` than its first; the key field is compared, so
    // that a change in hints or flags cannot hide a reused key (review C31).
    assert_ne!(&first_bytes[2..34], &own[2..34], "C repeated its public key across ceremonies");
    let side =if own[2..34] < theirs[2..34] { "Lo" } else { "Hi" };
    let events: Vec<&str> = shown.lines().filter(|line| paired_event(line) == Some(Form::Json)).collect();
    let tail = format!(r#","ev":"paired","peer":"2","side":"{}"}}"#, side.to_lowercase());
    let time = events.first().and_then(|line| line.strip_prefix(r#"{"t":"#)?.strip_suffix(&tail));
    assert!(events.len() == 1 && time.is_some_and(seconds), "{shown}");
    assert!(shown.lines().any(|line| line.starts_with(&format!("paired: this is peer 2 here ({side} side). ")) && line.contains(LOOKALIKE)), "{shown}");
    // Each pair works under its own handle: D seals `old` to a file for C
    // under its pair 1 (review C29), and E `new` under its pair 1; C opens
    // each, the first from its peer 1, the second from its peer 2, then
    // seals `two` to its peer 2, which E opens as from its peer 1, C (review
    // C30). A second record that is not the one made with E opens neither.
    for (dir, name, data) in [(&d, "first-check", "old"), (&e, "second-check", "new")] {
        let output = demo_with_in(&["run", dir.to_str().unwrap()], &format!("/file-out {name} {data}\n/quit\n"), &files);
        let shown = text(&output.stdout);
        assert!(output.status.success(), "{shown}");
        assert!(shown.lines().any(|line| line.starts_with(&format!("event: file_written peer=1 path={name} "))), "{shown}");
    }
    let reads = |shown: &str| -> Vec<String> {
        let read = |line: &&str| line.starts_with("event: delivered ") || line.starts_with("event: file_read ");
        shown.lines().filter(read).map(str::to_string).collect()
    };
    let input = "/file-in first-check\n/file-in second-check\n/to 2\n/file-out third-check two\n/quit\n";
    let output = demo_with_in(&["run", c.to_str().unwrap()], input, &files);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    let expected = [
        "event: delivered peer=1 len=3 hex=6f6c64 via=file",
        "event: file_read path=first-check result=opened",
        "event: delivered peer=2 len=3 hex=6e6577 via=file",
        "event: file_read path=second-check result=opened",
    ];
    assert_eq!(reads(&shown), expected, "{shown}");
    assert!(shown.lines().any(|line| line.starts_with("event: file_written peer=2 path=third-check ")), "{shown}");
    let output = demo_with_in(&["run", e.to_str().unwrap()], "/file-in third-check\n/quit\n", &files);
    let shown = text(&output.stdout);
    assert!(output.status.success(), "{shown}");
    let expected = ["event: delivered peer=1 len=3 hex=74776f via=file", "event: file_read path=third-check result=opened"];
    assert_eq!(reads(&shown), expected, "{shown}");
    drop((fourth, fifth));
    for dir in [c, d, e, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Once the pair is stored, the demo ends with success, even when what it
/// says can no longer be written: here the reader of its output has gone
/// before the text is given (review R4). A stored pair must not be reported
/// as a failure. The text is given once and the demo then writes once, so
/// the test first makes sure that nobody can read it ([`unread`]).
#[test]
fn the_demo_reports_a_stored_pair_as_paired_when_its_output_is_gone() {
    use std::io::{Read, Write};
    let (a, b) = (directory("gone-a"), directory("gone-b"));
    let wait = std::time::Duration::from_secs(10);
    let (mut first, a_text) = a_peer(&a, &[]);
    let (mut child, output) = past_the_prompt(&b, wait);
    unread(output, wait);
    // The reader has gone; then the text is given.
    child.stdin.take().unwrap().write_all(format!("{a_text}\n").as_bytes()).unwrap();
    let ended = exited_ok(&mut child, wait);
    let _ = child.kill();
    let _ = child.wait();
    let mut errors = String::new();
    let _ = child.stderr.take().unwrap().read_to_string(&mut errors);
    assert!(ended, "the demo failed after storing the pair: {errors}");
    assert!(holds_a_pair(&b));
    // A's ceremony was open all the while B took its payload (review C51).
    assert!(first.offering(), "{}", first.shown());
    drop(first);
    for dir in [a, b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Starts `pair` for a new endpoint in `dir`, bound to 127.0.0.1, reads its
/// output up to the prompt for the peer's payload, and closes the reader of
/// its output (review C4: within `wait`, or the test fails). Returns the
/// demo and a writing end of the same pipe.
///
/// The pipe may still have a reader then: on Unix a child that another test
/// is starting at that moment holds a copy of every descriptor of this
/// process until its `exec`, close-on-exec or not. What the demo writes
/// meanwhile succeeds.
fn past_the_prompt(dir: &std::path::Path, wait: std::time::Duration) -> (std::process::Child, std::io::PipeWriter) {
    use std::io::{BufRead, Read};
    let (reader, writer) = std::io::pipe().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mdp-demo"))
        .args(["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"])
        .stdin(Stdio::piped())
        .stdout(writer.try_clone().unwrap())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the demo runs");
    let mut output = std::io::BufReader::new(reader);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = Read::by_ref(&mut output).lines().map_while(Result::ok).any(|s| s.starts_with("Paste the peer's payload"));
        // The reader goes before the test is told, so that nothing written
        // after the prompt can reach it.
        drop(output);
        let _ = tx.send(found);
    });
    if rx.recv_timeout(wait) != Ok(true) {
        let _ = child.kill();
        let _ = child.wait();
        panic!("no pairing prompt before deadline");
    }
    (child, writer)
}

/// Waits until the pipe of `output` has no reader left, within `wait`, or the
/// test fails: a write to it is then refused, and none can succeed again.
fn unread(mut output: std::io::PipeWriter, wait: std::time::Duration) {
    use std::io::Write;
    let until = std::time::Instant::now() + wait;
    while output.write_all(b"\n").is_ok() {
        assert!(std::time::Instant::now() < until, "the demo's output still has a reader");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// Before the pair is stored, output that cannot be written ends the
/// pairing with an error, not a panic, and nothing is stored: here the
/// reader of the demo's output has gone before a text that is rejected is
/// given (review C2). It is given again until the demo ends: what the demo
/// writes for the first may still have a reader ([`past_the_prompt`]).
#[test]
fn the_demo_ends_a_pairing_without_a_panic_when_its_output_is_gone() {
    use std::io::{Read, Write};
    let b = directory("gone-early-b");
    let wait = std::time::Duration::from_secs(10);
    let (mut child, output) = past_the_prompt(&b, wait);
    drop(output);
    // Standard input is kept open: a demo that went on would wait for more.
    let mut input = child.stdin.take().unwrap();
    let until = std::time::Instant::now() + wait;
    let mut status = None;
    while status.is_none() && std::time::Instant::now() < until {
        // Refused if the demo has just ended.
        let _ = input.write_all(b"=\n");
        status = ended(&mut child, std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    drop(input);
    let mut errors = String::new();
    let _ = child.stderr.take().unwrap().read_to_string(&mut errors);
    let status = status.unwrap_or_else(|| panic!("the demo did not end: {errors}"));
    assert_eq!(status.code(), Some(1), "{errors}");
    assert!(!errors.contains("panicked"), "{errors}");
    assert!(holds_no_pair(&b));
    let _ = std::fs::remove_dir_all(b);
}

/// An error output that cannot be written does not turn a pairing's
/// failure into a panic: here the reader of standard error has gone, and
/// standard input ends after the prompt with no payload given. The demo
/// ends with its ordinary error exit, and nothing is stored (review C8).
#[test]
fn the_demo_ends_a_failed_pairing_without_a_panic_when_its_error_output_is_gone() {
    use std::io::BufRead;
    let b = directory("gone-errors-b");
    let wait = std::time::Duration::from_secs(10);
    let mut child = Command::new(env!("CARGO_BIN_EXE_mdp-demo"))
        .args(["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the demo runs");
    drop(child.stderr.take());
    // Standard output is read to its end, so that it stays writable.
    let output = std::io::BufReader::new(child.stdout.take().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in output.lines().map_while(Result::ok) {
            if line.starts_with("Paste the peer's payload") {
                let _ = tx.send(());
            }
        }
    });
    if rx.recv_timeout(wait).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("no pairing prompt before deadline");
    }
    drop(child.stdin.take());
    let status = ended(&mut child, wait);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status.and_then(|s| s.code()), Some(1), "{status:?}");
    assert!(holds_no_pair(&b));
    let _ = std::fs::remove_dir_all(b);
}

/// A pair the store cannot take is not reported as paired: the demo says
/// nothing of a pair, stores none and ends with a failure. A directory
/// stands where the store writes the temporary file of peer 1's state.
#[test]
fn the_demo_reports_no_pair_it_could_not_store() {
    let (a, b) = (directory("unstored-a"), directory("unstored-b"));
    std::fs::create_dir_all(b.join("pair-1.state.tmp").join("inside")).unwrap();
    let wait = std::time::Duration::from_secs(10);
    let (mut first, a_text) = a_peer(&a, &[]);
    let mut second = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    second.type_line(&a_text);
    drop(second.child.stdin.take());
    let status = ended(&mut second.child, wait);
    let whole = second.rest(wait);
    let shown = second.shown();
    assert!(whole, "the output did not end: {shown}");
    // The demo's ordinary error exit, not a panic's (review C9).
    assert_eq!(status.and_then(|s| s.code()), Some(1), "{status:?}\n{shown}");
    // The two lines that report a pair, not the letters `paired`, which the
    // printed payload text can hold (review C3).
    assert!(reports_no_pair(shown.lines()), "{shown}");
    assert!(!b.join("pair-1.state").exists());
    // A's ceremony was open all the while B took its payload (review C51).
    assert!(first.offering(), "{}", first.shown());
    drop(first);
    for dir in [a, b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// `--payload-out` is refused a path in the endpoint's own directory, before
/// anything is written: the payload file would replace whatever has that
/// name there, a stored pair's state among them (review R5). Nor anywhere
/// under it, as `exchange/own.payload`: the directory is the endpoint's
/// persistent storage, which keeps nothing of a ceremony but the pair
/// record (spec 01, "Pair record"; review C36). However the path is written:
/// through `..`, relative to the working directory, in another case where
/// the directory folds case (found by looking a name up in it, not assumed
/// from the system; review C90), through a link outside it (a junction on
/// Windows, which needs no administrator, a symbolic link on Unix), or, on
/// Linux, through a bind mount of the directory, which resolves to another
/// path and is told by device and inode (review C86; made in a mount
/// namespace of the demo's own where `unshare` lets this user, else not
/// run), and, on Linux, through a bind mount of `exchange` alone, told by
/// the walk of the directories under the endpoint's (review C95). Nothing
/// is bound, and what the directory held is as it was. On Windows a path
/// through this machine's administrative share, to the directory or into
/// it, is now refused as a share before the store is opened (round 44,
/// review C92), and so is the sibling through the share. A sibling whose
/// name begins with the directory's is not under it, and takes the payload
/// file; so does a directory a symbolic link inside the endpoint's leads to
/// (Unix: links under the endpoint's are not followed). A directory whose
/// `lock` file another open file holds locked is refused with words that
/// say a lock was seen, not that it is the endpoint's own (review C94):
/// another endpoint's directory while that endpoint is open, and a
/// directory whose `lock` this test holds. A directory not there yet, made by
/// the store, is refused with the store open. What cannot be shown outside is
/// refused, with words that say so (review C100): a directory whose `lock`
/// file cannot be opened to be probed; and on Unix, where a directory under
/// the endpoint's cannot be listed, a payload file anywhere.
#[test]
fn the_demo_writes_no_payload_file_into_its_own_directory() {
    let dir = directory("own-dir");
    std::fs::create_dir_all(dir.join("exchange")).unwrap();
    // On Unix the store opens only a directory no other user can reach.
    #[cfg(unix)]
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("exchange").join("probe"), b"probe").unwrap();
    std::fs::write(dir.join("pair-1.state"), b"a stored state").unwrap();
    let (above, name) = (dir.parent().unwrap().to_path_buf(), PathBuf::from(dir.file_name().unwrap()));
    let sibling = directory("own-dir-exchange");
    std::fs::create_dir_all(&sibling).unwrap();
    let link = directory("own-dir-link");
    #[cfg(windows)]
    {
        let made = Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(&link).arg(dir.join("exchange")).output().unwrap();
        assert!(made.status.success(), "{}{}", text(&made.stdout), text(&made.stderr));
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("exchange"), &link).unwrap();
    let inside = dir.join("exchange").join("own.payload");
    // The path given, the working directory it is given in, and where the
    // payload file would be.
    let mut cases = vec![
        (dir.join("pair-1.state"), above.clone(), dir.join("pair-1.state")),
        (dir.join("new.payload"), above.clone(), dir.join("new.payload")),
        (inside.clone(), above.clone(), inside.clone()),
        (name.join("exchange").join("own.payload"), above.clone(), inside.clone()),
        (PathBuf::from("exchange").join("own.payload"), dir.clone(), inside.clone()),
        (PathBuf::from("own.payload"), dir.join("exchange"), inside.clone()),
        (sibling.join("..").join(&name).join("exchange").join("own.payload"), above.clone(), inside.clone()),
    ];
    // Another case only where it leads to this directory (review C90).
    let upper = dir.to_str().map(|dir| PathBuf::from(dir.to_uppercase()).join("EXCHANGE").join("own.payload"));
    cases.extend(upper.filter(|p| p.with_file_name("probe").is_file()).map(|target| (target, above.clone(), inside.clone())));
    cases.push((link.join("own.payload"), above.clone(), inside.clone()));
    let pair = |target: &std::path::Path, cwd: &std::path::Path| {
        use std::ffi::OsStr;
        let arguments = [OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-out"), target.as_os_str()];
        demo_with_in(&arguments, "", cwd)
    };
    for (target, cwd, lands) in &cases {
        let output = pair(target, cwd);
        let case = format!("{} in {}", target.display(), cwd.display());
        // The demo's ordinary error exit, not a panic's.
        assert_eq!(output.status.code(), Some(1), "{case}: {}", text(&output.stderr));
        assert!(text(&output.stderr).contains("own directory"), "{case}: {}", text(&output.stderr));
        assert!(!text(&output.stdout).contains("bound "), "{case}: {}", text(&output.stdout));
        assert_eq!(std::fs::read(dir.join("pair-1.state")).unwrap(), b"a stored state", "{case}");
        assert!(!dir.join("new.payload").exists() && !dir.join("bind").exists(), "{case}");
        assert!(*lands == dir.join("pair-1.state") || !lands.exists(), "{case}");
    }
    // A directory not there yet, which the store makes: there is nothing to
    // ask before the store is opened, and with it open the payload file in
    // it is refused all the same.
    let fresh = directory("own-dir-fresh");
    let target = fresh.join("own.payload");
    let output = {
        use std::ffi::OsStr;
        let arguments = [OsStr::new("pair"), fresh.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-out"), target.as_os_str()];
        demo_with_in(&arguments, "", &above)
    };
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("own directory"), "{}", text(&output.stderr));
    assert!(text(&output.stdout).is_empty() && !target.exists() && !fresh.join("bind").exists(), "{}", text(&output.stdout));
    let _ = std::fs::remove_dir_all(&fresh);
    // Through this machine's administrative share (Windows): refused as a
    // share before the store is opened (round 44, review C92; round 43's
    // lock probe told these, and is now tested with inert files in the
    // unit test `the_lock_probes_see_a_held_file_by_any_name_and_leave_no_lock`).
    // The directory itself, a directory inside it, and the sibling. Run
    // where the share can be used, so that a demo without the refusal would
    // write through it.
    #[cfg(windows)]
    match (through_share(&dir), through_share(&sibling)) {
        (Some(shared), Some(beside)) if shared.join("exchange").join("probe").is_file() => {
            for target in [shared.join("pair-1.state"), shared.join("new.payload"), shared.join("exchange").join("own.payload"), beside.join("shared.payload")] {
                let output = pair(&target, &above);
                let case = target.display().to_string();
                assert_eq!(output.status.code(), Some(1), "{case}: {}", text(&output.stderr));
                assert!(text(&output.stderr).contains("is on a network share"), "{case}: {}", text(&output.stderr));
                assert!(text(&output.stdout).is_empty(), "{case}: {}", text(&output.stdout));
                assert_eq!(std::fs::read(dir.join("pair-1.state")).unwrap(), b"a stored state", "{case}");
                assert!(!dir.join("new.payload").exists() && !inside.exists() && !sibling.join("shared.payload").exists(), "{case}");
                assert!(!dir.join("bind").exists(), "{case}");
            }
        }
        _ => eprintln!("not run: no administrative share of {} here", dir.display()),
    }
    // Another endpoint's directory, while that endpoint is open (its run of
    // `pair` waits for the peer's payload, its store open): refused, a lock
    // seen; its directory as it was (review C94: why contention on `lock` is
    // refused, and said as such).
    let other = directory("own-dir-other");
    let mut open = Running::start(&["pair", other.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    assert!(open.wait_for("payload: ", std::time::Duration::from_secs(10)).is_some(), "{}", open.shown());
    // And a directory whose `lock` file this test holds locked.
    let held = directory("own-dir-held");
    std::fs::create_dir_all(held.join("sub")).unwrap();
    let lock = std::fs::File::create(held.join("lock")).unwrap();
    lock.lock().unwrap();
    for (target, at) in [(other.join("new.payload"), &other), (held.join("sub").join("own.payload"), &held)] {
        let output = pair(&target, &above);
        let (case, errors) = (target.display().to_string(), text(&output.stderr));
        assert_eq!(output.status.code(), Some(1), "{case}: {errors}");
        assert!(errors.contains("`lock` file another open file holds locked") && !errors.contains("own directory"), "{case}: {errors}");
        assert!(errors.contains(&format!("is in {}", at.display())), "{case}: {errors}");
        assert!(!text(&output.stdout).contains("bound ") && !target.exists(), "{case}: {}", text(&output.stdout));
    }
    assert!(open.offering() && holds_no_pair(&other) && !other.join("new.payload").exists(), "{}", open.shown());
    drop(open);
    drop(lock);
    // A directory whose `lock` file cannot be opened to be probed (Windows:
    // held open with no sharing; Unix: no permission, not run where this
    // user opens it all the same): nothing is shown, so it is refused with
    // words that say so, not written into (review C100).
    let unprobed = directory("own-dir-unprobed");
    std::fs::create_dir_all(&unprobed).unwrap();
    std::fs::write(unprobed.join("lock"), b"").unwrap();
    #[cfg(windows)]
    let unopened = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(0).open(unprobed.join("lock")).unwrap()
    };
    #[cfg(unix)]
    std::fs::set_permissions(unprobed.join("lock"), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::File::open(unprobed.join("lock")).is_err() {
        let target = unprobed.join("own.payload");
        let output = pair(&target, &above);
        let errors = text(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{errors}");
        assert!(errors.contains("could not be verified to be outside endpoint storage"), "{errors}");
        assert!(!text(&output.stdout).contains("bound ") && !target.exists(), "{}", text(&output.stdout));
    } else {
        eprintln!("not run: {} can be opened here all the same", unprobed.join("lock").display());
    }
    #[cfg(windows)]
    drop(unopened);
    #[cfg(unix)]
    std::fs::set_permissions(unprobed.join("lock"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    for path in [&other, &held, &unprobed] {
        let _ = std::fs::remove_dir_all(path);
    }
    // The sibling `<dir>-exchange` is not under `<dir>`: the payload file is
    // written there, and the demo then asks for the peer's payload, and,
    // with standard input at its end, stores nothing. On Unix the sibling
    // holds a FIFO named `lock`, which the probe does not open (it would
    // wait for a writer; round 43).
    #[cfg(unix)]
    if !Command::new("mkfifo").arg(sibling.join("lock")).status().is_ok_and(|status| status.success()) {
        eprintln!("not run: no FIFO could be made here");
    }
    let beside = sibling.join("own.payload");
    let output = pair(&beside, &above);
    let shown = text(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{shown}{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("no payload was given"), "{shown}{}", text(&output.stderr));
    assert!(shows_payload(shown.lines(), &std::fs::read(&beside).unwrap()), "{shown}");
    assert!(!inside.exists() && pair_entries(&dir) == ["pair-1.state"], "{shown}");
    assert_eq!(std::fs::read(dir.join("pair-1.state")).unwrap(), b"a stored state", "{shown}");
    // A symbolic link inside the endpoint's directory to the sibling (Unix)
    // is not followed by the walk of the directories under it (review C95):
    // the sibling is not under the endpoint's, and takes the payload file.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&sibling, dir.join("exchange").join("to-sibling")).unwrap();
        let beside = sibling.join("linked.payload");
        let output = pair(&beside, &above);
        let shown = text(&output.stdout);
        assert!(text(&output.stderr).contains("no payload was given"), "{shown}{}", text(&output.stderr));
        assert!(shows_payload(shown.lines(), &std::fs::read(&beside).unwrap()), "{shown}");
        std::fs::remove_file(dir.join("exchange").join("to-sibling")).unwrap();
    }
    // review C86's sequence: the directory holds pair 1, and `--payload-out`
    // names `pair-1.state` through a bind mount of the directory; and review
    // C95's: `--payload-out` names a file in a bind mount of `exchange`
    // alone, whose path above never passes the directory and holds no
    // `lock` of the store's.
    #[cfg(target_os = "linux")]
    for (source, target) in [(dir.clone(), "pair-1.state"), (dir.join("exchange"), "own.payload")] {
        let mount = directory("own-dir-mount");
        std::fs::create_dir_all(&mount).unwrap();
        let (out, err) = (sibling.join("mount.out"), sibling.join("mount.err"));
        let script = r#"mount --bind "$1" "$2" && echo mounted >&2 && shift 2 && exec "$@""#;
        let listed = |dir: &std::path::Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
            names.sort();
            names
        };
        let before = (listed(&dir), listed(&dir.join("exchange")));
        let child = Command::new("unshare")
            .args(["-r", "-m", "sh", "-c", script, "sh"])
            .arg(&source)
            .arg(&mount)
            .arg(env!("CARGO_BIN_EXE_mdp-demo"))
            .arg("pair")
            .arg(&dir)
            .args(["--bind", "127.0.0.1", "--allow-v1", "--payload-out"])
            .arg(mount.join(target))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .spawn();
        match child {
            Ok(mut child) => {
                let status = ended(&mut child, std::time::Duration::from_secs(30));
                let _ = child.kill();
                let (shown, errors) = (text(&std::fs::read(&out).unwrap()), text(&std::fs::read(&err).unwrap()));
                if errors.lines().any(|line| line == "mounted") {
                    assert_eq!(status.and_then(|s| s.code()), Some(1), "{target}: {shown}{errors}");
                    assert!(errors.contains("own directory") && !shown.contains("bound "), "{target}: {shown}{errors}");
                    assert_eq!(std::fs::read(dir.join("pair-1.state")).unwrap(), b"a stored state", "{target}: {shown}{errors}");
                    assert_eq!((listed(&dir), listed(&dir.join("exchange"))), before, "{target}: {shown}{errors}");
                    assert!(!inside.exists(), "{target}: {shown}{errors}");
                } else {
                    eprintln!("not run: no bind mount could be made here: {errors}");
                }
            }
            Err(error) => eprintln!("not run: unshare: {error}"),
        }
        let _ = std::fs::remove_dir(&mount);
    }
    // review C100 (Unix): another endpoint directory holds `hidden`, which
    // this user may pass through but not list, and `hidden/exchange` in it.
    // The walk of the directories under the endpoint's cannot see what is
    // in `hidden`, so no path can be shown to be outside: a payload file in
    // the sibling is refused with words that say so, before anything is
    // bound or written; and on Linux, the review's sequence, a file in a bind
    // mount of `hidden/exchange` alone, is refused the same way and
    // nothing lands in `hidden/exchange`. Not run where this user can list
    // `hidden` all the same.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unlisted = directory("own-dir-unlisted");
        std::fs::create_dir_all(unlisted.join("hidden").join("exchange")).unwrap();
        std::fs::set_permissions(&unlisted, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(unlisted.join("hidden"), std::fs::Permissions::from_mode(0o100)).unwrap();
        if std::fs::read_dir(unlisted.join("hidden")).is_err() {
            let pair_unlisted = |target: &std::path::Path, cwd: &std::path::Path| {
                use std::ffi::OsStr;
                let arguments = [OsStr::new("pair"), unlisted.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-out"), target.as_os_str()];
                demo_with_in(&arguments, "", cwd)
            };
            let target = sibling.join("unverified.payload");
            let output = pair_unlisted(&target, &above);
            let errors = text(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{errors}");
            assert!(errors.contains("could not be verified to be outside endpoint storage"), "{errors}");
            assert!(text(&output.stdout).is_empty() && !target.exists() && !unlisted.join("bind").exists(), "{}", text(&output.stdout));
            #[cfg(target_os = "linux")]
            {
                let mount = directory("own-dir-unlisted-mount");
                std::fs::create_dir_all(&mount).unwrap();
                let (out, err) = (sibling.join("unlisted.out"), sibling.join("unlisted.err"));
                let script = r#"mount --bind "$1" "$2" && echo mounted >&2 && shift 2 && exec "$@""#;
                let child = Command::new("unshare")
                    .args(["-r", "-m", "sh", "-c", script, "sh"])
                    .arg(unlisted.join("hidden").join("exchange"))
                    .arg(&mount)
                    .arg(env!("CARGO_BIN_EXE_mdp-demo"))
                    .arg("pair")
                    .arg(&unlisted)
                    .args(["--bind", "127.0.0.1", "--allow-v1", "--payload-out"])
                    .arg(mount.join("own.payload"))
                    .stdin(Stdio::null())
                    .stdout(std::fs::File::create(&out).unwrap())
                    .stderr(std::fs::File::create(&err).unwrap())
                    .spawn();
                match child {
                    Ok(mut child) => {
                        let status = ended(&mut child, std::time::Duration::from_secs(30));
                        let _ = child.kill();
                        let (shown, errors) = (text(&std::fs::read(&out).unwrap()), text(&std::fs::read(&err).unwrap()));
                        if errors.lines().any(|line| line == "mounted") {
                            assert_eq!(status.and_then(|s| s.code()), Some(1), "{shown}{errors}");
                            // In the demo's user namespace it is root over this
                            // user's files, and may list `hidden` after all:
                            // then the walk finds the mount, and says so.
                            let refused = errors.contains("could not be verified to be outside endpoint storage") || errors.contains("own directory");
                            assert!(refused && shown.is_empty(), "{shown}{errors}");
                            assert!(!unlisted.join("hidden").join("exchange").join("own.payload").exists(), "{shown}{errors}");
                        } else {
                            eprintln!("not run: no bind mount could be made here: {errors}");
                        }
                    }
                    Err(error) => eprintln!("not run: unshare: {error}"),
                }
                let _ = std::fs::remove_dir(&mount);
            }
        } else {
            eprintln!("not run: {} can be listed here all the same", unlisted.join("hidden").display());
        }
        std::fs::set_permissions(unlisted.join("hidden"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&unlisted);
    }
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&link);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&link);
    for path in [dir, sibling] {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// `--payload-out` may not be the `--payload-in` file: "The endpoint does
/// not delete, rename, move, mark or rewrite a file it was given" (spec 06,
/// rule 8). Where the two options name one file that the demo can tell is
/// one, whether the peer's file is there yet or not, the pairing is refused
/// with the usage and the ordinary error exit, before anything is bound or
/// written: nothing printed, nothing bound or stored, the peer's file byte
/// for byte as it was (or still not there), no other file. The paths: the
/// same path, through `.` or `..`, relative to the working directory
/// (either option), through a link to its directory (a junction on
/// Windows, which needs no administrator, a symbolic link on Unix; either
/// option), in another case where the directory folds case (looked up in
/// the directory, not assumed from the system; review C90), a hard link to
/// the file (either option), and on Unix a symbolic link to the file itself
/// (review C83). On Unix the hard link is told by device and inode; on
/// Windows by the lock probe (round 43): a shared lock on the `--payload-in`
/// file is seen through the other name. Each refusal leaves both operands,
/// read by the paths given in the working directory given (a link outside
/// `exchange` too), with the peer's bytes, and a symbolic link given still a
/// link to the file (review C96). A path through this machine's share is
/// refused earlier, as a share (round 44; `the_demo_puts_no_payload_file_on_a_network_share`).
/// What the demo cannot tell (limits recorded at `is_same` in the demo): a
/// file not there yet named another way by the other option (another case
/// on a directory that folds case), where there is nothing to lock: the
/// demo reads back its own payload and rejects it, nothing stored while
/// the pairing is open (review C89), then pairs with the text typed. Each
/// pair made agrees with the peer whose payload it took: a datagram that
/// peer seals under its own record opens at the demo (review C88). Two names
/// of two files are never refused (review C82): in a directory where `peer`
/// and `PEER` are two files, the demo pairs with `peer`, writes `PEER`, and
/// `peer` keeps its bytes; and two files, the output held locked by another
/// open file (shared or exclusive, through a handle of the test's own), are
/// not refused by the probe, which tells that lock from its own (review
/// C94), the output holding the same bytes as the input (review C104: no
/// identity by content): the demo pairs and replaces the output.
#[test]
fn the_demo_refuses_a_payload_out_file_that_is_its_payload_in_file() {
    use mdp::pairing::Ceremony;
    use std::ffi::OsStr;
    let files = directory("same-file-x");
    let exchange = files.join("exchange");
    std::fs::create_dir_all(exchange.join("sub")).unwrap();
    let link = directory("same-file-link");
    #[cfg(windows)]
    {
        let made = Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(&link).arg(&exchange).output().unwrap();
        assert!(made.status.success(), "{}{}", text(&made.stdout), text(&made.stderr));
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&exchange, &link).unwrap();
    let input = exchange.join("peer");
    // Whether this directory folds case, looked up (review C90).
    write_whole(&input, b"case probe");
    let folds = exchange.join("PEER").is_file();
    std::fs::remove_file(&input).unwrap();
    let hard = files.join("peer-hard");
    let pair = |dir: &std::path::Path, output: &std::path::Path, input: &std::path::Path, cwd: &std::path::Path, typed: &str| {
        let arguments = [
            OsStr::new("pair"),
            dir.as_os_str(),
            OsStr::new("--bind"),
            OsStr::new("127.0.0.1"),
            OsStr::new("--allow-v1"),
            OsStr::new("--payload-out"),
            output.as_os_str(),
            OsStr::new("--payload-in"),
            input.as_os_str(),
        ];
        demo_with_in(&arguments, typed, cwd)
    };
    let names = |dir: &std::path::Path| -> Vec<std::ffi::OsString> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    // The run paired, once, with `peer` and nothing else: its side is the
    // one spec 01 gives from the two `E`, `peer`, given the payload the run
    // printed, takes the other, and a datagram `peer` seals under its
    // record opens at the run's endpoint as peer 1, which a record made
    // from any other payload bytes could not do (review C88).
    let paired_with = |peer: &mut Ceremony, dir: &std::path::Path, shown: &str, case: &str| {
        assert!(reports_one_pair(shown.lines(), Form::Text) && holds_a_pair(dir), "{case}: {shown}");
        let printed = shown.lines().find_map(|line| line.strip_prefix("payload: ")).unwrap_or_else(|| panic!("{case}: {shown}"));
        let (own, theirs) = (from_base64url(printed), offered(peer));
        let side = if own[2..34] < from_base64url(&theirs)[2..34] { "lo" } else { "hi" };
        assert!(shown.lines().any(|line| line == format!("event: paired peer=1 side={side}")), "{case}: {shown}");
        let record = peer.complete_text(printed).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_ne!(format!("{:?}", record.side()).to_lowercase(), side, "{case}");
        let scratch = dir.with_extension("agreement");
        std::fs::create_dir_all(&scratch).unwrap();
        let packet = sealed_under(record, &scratch.join("sender"), b"ok");
        mdp::file::write(&scratch.join("probe"), &packet).unwrap();
        let run = demo_with_in(&[OsStr::new("run"), dir.as_os_str()], "/file-in probe\n/quit\n", &scratch);
        let opened = text(&run.stdout);
        assert!(run.status.success() && opened.lines().any(|s| s == "event: delivered peer=1 len=2 hex=6f6b via=file"), "{case}: {opened}");
        std::fs::remove_dir_all(scratch).unwrap();
    };

    // Refused: the `--payload-out` given, the `--payload-in` given, the
    // working directory they are given in, and whether the case is also
    // run with the peer's file not there yet.
    let mut refused = vec![
        (input.clone(), input.clone(), files.clone(), true),
        (exchange.join(".").join("peer"), input.clone(), files.clone(), true),
        (exchange.join("sub").join("..").join("peer"), input.clone(), files.clone(), true),
        (PathBuf::from("exchange").join("peer"), input.clone(), files.clone(), true),
        (PathBuf::from("peer"), input.clone(), exchange.clone(), true),
        (input.clone(), PathBuf::from("..").join("peer"), exchange.join("sub"), true),
        (link.join("peer"), input.clone(), files.clone(), true),
        (input.clone(), link.join("peer"), files.clone(), true),
    ];
    if folds {
        refused.push((exchange.join("PEER"), input.clone(), files.clone(), false));
        refused.push((input.clone(), exchange.join("Peer"), files.clone(), false));
    }
    // A hard link to the file, either way round (on Unix told by device
    // and inode, on Windows by the lock probe, round 43), and on Unix a
    // symbolic link to the file itself, each outside `exchange`, so that
    // its entries are counted as for the others (review C83).
    refused.push((input.clone(), hard.clone(), files.clone(), false));
    refused.push((hard.clone(), input.clone(), files.clone(), false));
    #[cfg(unix)]
    refused.push((input.clone(), files.join("input-link"), files.clone(), false));
    let original = b"the peer's payload file".to_vec();
    for (i, (output, given, cwd, absent_too)) in refused.iter().enumerate() {
        for there in [true, false] {
            if !there && !absent_too {
                continue;
            }
            let case = format!("--payload-out {} --payload-in {} in {}, there: {there}", output.display(), given.display(), cwd.display());
            let _ = std::fs::remove_file(&input);
            if there {
                write_whole(&input, &original);
                if *given == hard || *output == hard {
                    std::fs::hard_link(&input, &hard).unwrap();
                }
                #[cfg(unix)]
                if *given == files.join("input-link") {
                    std::os::unix::fs::symlink(&input, given).unwrap();
                }
            }
            let dir = directory(&format!("same-file-{i}-{there}"));
            let run = pair(&dir, output, given, cwd, "");
            let (shown, errors) = (text(&run.stdout), text(&run.stderr));
            // The demo's ordinary error exit, not a panic's.
            assert_eq!(run.status.code(), Some(1), "{case}: {shown}{errors}");
            assert!(errors.contains("is the --payload-in file") && errors.contains("usage:"), "{case}: {errors}");
            assert!(shown.is_empty() && holds_no_pair(&dir) && !dir.join("bind").exists(), "{case}: {shown}");
            if there {
                assert_eq!(std::fs::read(&input).unwrap(), original, "{case}");
                assert_eq!(names(&exchange), ["peer", "sub"], "{case}");
                // Each operand, as given in the working directory given,
                // still the peer's file, a link outside `exchange` too; a
                // symbolic link given still a link to it (review C96).
                for operand in [given, output] {
                    let path = cwd.join(operand);
                    assert_eq!(std::fs::read(&path).unwrap(), original, "{case}: {}", path.display());
                    #[cfg(unix)]
                    if path == files.join("input-link") {
                        assert_eq!(std::fs::read_link(&path).unwrap(), input, "{case}");
                    }
                }
            } else {
                assert_eq!(names(&exchange), ["sub"], "{case}");
            }
            let _ = std::fs::remove_file(&hard);
            let _ = std::fs::remove_file(files.join("input-link"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    // Two files, both there, the output held locked through a handle of
    // the test's own, shared or exclusive: not refused (review C94; the lock
    // probe sees `other` held with its own lock released, so the lock is not
    // its own). The demo pairs with the peer's file, which keeps its bytes,
    // and its payload replaces `other`.
    let other = files.join("other");
    for exclusive in [false, true] {
        let case = format!("two files, the output held locked (exclusive: {exclusive})");
        let _ = std::fs::remove_file(&input);
        let mut peer = Ceremony::start_v1(0, &[]).unwrap();
        let bytes = peer.payload().unwrap().to_vec();
        write_whole(&input, &bytes);
        // The same bytes in the other file (review C104): two files with the
        // same content are two files.
        write_whole(&other, &bytes);
        let held = std::fs::File::open(&other).unwrap();
        if exclusive { held.lock().unwrap() } else { held.lock_shared().unwrap() }
        let dir = directory(&format!("same-file-held-{exclusive}"));
        let run = pair(&dir, &other, &input, &files, "");
        let shown = text(&run.stdout);
        assert!(run.status.success(), "{case}: {shown}{}", text(&run.stderr));
        assert!(!shown.lines().any(|line| line.starts_with("payload rejected")), "{case}: {shown}");
        paired_with(&mut peer, &dir, &shown, &case);
        drop(held);
        assert!(shows_payload(shown.lines(), &std::fs::read(&other).unwrap()), "{case}: {shown}");
        assert_eq!(std::fs::read(&input).unwrap(), bytes, "{case}");
        assert_eq!(names(&exchange), ["peer", "sub"], "{case}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    let _ = std::fs::remove_file(&other);
    let _ = std::fs::remove_file(&input);

    // An existing output the lock probe cannot open (Windows: held open with
    // no sharing; Unix: no permission, not run where this user opens it all
    // the same): it cannot be told apart from the input, and is refused
    // with words that say so; the input keeps its bytes (review C100).
    {
        let peer = Ceremony::start_v1(0, &[]).unwrap();
        let bytes = peer.payload().unwrap().to_vec();
        write_whole(&input, &bytes);
        write_whole(&other, b"another file");
        #[cfg(windows)]
        let unopened = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().read(true).share_mode(0).open(&other).unwrap()
        };
        #[cfg(unix)]
        std::fs::set_permissions(&other, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        if std::fs::File::open(&other).is_err() {
            let dir = directory("same-file-unprobed");
            let run = pair(&dir, &other, &input, &files, "");
            let (shown, errors) = (text(&run.stdout), text(&run.stderr));
            assert_eq!(run.status.code(), Some(1), "{shown}{errors}");
            assert!(errors.contains("cannot be told apart from the --payload-in file") && errors.contains("usage:"), "{errors}");
            assert!(shown.is_empty() && holds_no_pair(&dir) && !dir.join("bind").exists(), "{shown}");
            assert_eq!(std::fs::read(&input).unwrap(), bytes);
            let _ = std::fs::remove_dir_all(&dir);
        } else {
            eprintln!("not run: {} can be opened here all the same", other.display());
        }
        #[cfg(windows)]
        drop(unopened);
        #[cfg(unix)]
        std::fs::set_permissions(&other, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_file(&other);
        let _ = std::fs::remove_file(&input);
    }

    // A file not there yet, named by the other option another way, is not
    // told to be the file (a limit; there is nothing to lock): on a
    // directory that folds case, another case. The demo publishes, reads
    // back its own payload and rejects it.
    // Nothing is stored at that moment, the pairing open (review C89), and
    // the peer's text typed then pairs.
    let mut absent = Vec::new();
    if folds {
        absent.extend([(exchange.join("PEER"), input.clone()), (input.clone(), exchange.join("PEER"))]);
    }
    for (i, (output, given)) in absent.iter().enumerate() {
        let case = format!("not there yet: --payload-out {} --payload-in {}", output.display(), given.display());
        let _ = std::fs::remove_file(&input);
        assert_eq!(names(&exchange), ["sub"], "{case}");
        let dir = directory(&format!("same-file-absent-{i}"));
        let mut peer = Ceremony::start_v1(0, &[]).unwrap();
        let arguments = ["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", output.to_str().unwrap(), "--payload-in", given.to_str().unwrap()];
        let mut r = Running::start(&arguments);
        let rejection = r.wait_for("payload rejected", std::time::Duration::from_secs(10)).unwrap_or_else(|| panic!("{case}: {}", r.shown()));
        assert!(rejection.contains("this endpoint's own") && rejection.ends_with("still open."), "{case}: {rejection}");
        assert!(holds_no_pair(&dir), "{case}: {}", r.shown());
        r.type_line(&offered(&peer));
        assert!(exited_ok(&mut r.child, std::time::Duration::from_secs(10)), "{case}: {}", r.shown());
        assert!(r.reported_one_pair(std::time::Duration::from_secs(10)), "{case}: {}", r.shown());
        let shown = r.shown();
        assert_eq!(shown.lines().filter(|line| line.starts_with("payload rejected")).count(), 1, "{case}: {shown}");
        paired_with(&mut peer, &dir, &shown, &case);
        assert!(shows_payload(shown.lines(), &std::fs::read(&input).unwrap()), "{case}: {shown}");
        assert_eq!(names(&exchange).len(), 2, "{case}: {:?}", names(&exchange));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Two files whose names differ only in case: neither refused nor
    // confused. On Windows, in a directory `fsutil` is asked to make
    // case-sensitive; run wherever `PEER` is then not `peer` (review C90).
    let sensitive = files.join("sensitive");
    std::fs::create_dir_all(&sensitive).unwrap();
    #[cfg(windows)]
    let _ = Command::new("fsutil").args(["file", "setCaseSensitiveInfo"]).arg(&sensitive).arg("enable").output();
    let (lower, upper) = (sensitive.join("peer"), sensitive.join("PEER"));
    let mut peer = Ceremony::start_v1(0, &[]).unwrap();
    let original = peer.payload().unwrap().to_vec();
    write_whole(&lower, &original);
    if !upper.exists() {
        let case = "two files, peer and PEER";
        let dir = directory("same-file-two");
        let run = pair(&dir, &upper, &lower, &files, "");
        let shown = text(&run.stdout);
        assert!(run.status.success(), "{case}: {shown}{}", text(&run.stderr));
        assert!(!shown.lines().any(|line| line.starts_with("payload rejected")), "{case}: {shown}");
        paired_with(&mut peer, &dir, &shown, case);
        assert_eq!(std::fs::read(&lower).unwrap(), original, "{case}");
        assert!(shows_payload(shown.lines(), &std::fs::read(&upper).unwrap()), "{case}: {shown}");
        assert_eq!(names(&sensitive), ["PEER", "peer"], "{case}");
        let _ = std::fs::remove_dir_all(&dir);
    } else {
        eprintln!("not run: names in {} are not case-sensitive here", sensitive.display());
    }
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&link);
    #[cfg(unix)]
    let _ = std::fs::remove_file(&link);
    let _ = std::fs::remove_dir_all(&files);
}

/// A `--payload-in` file that is there but is not a regular file or cannot
/// be read ends the pairing with the usage and the ordinary error exit,
/// before anything is bound or written: a peer's payload that exists is
/// never written over unread, and nothing is waited for (review C87). A
/// directory; a FIFO (Unix; round 43); a file another program holds open
/// with no sharing (Windows)
/// or that has no read permission (Unix; not run where the test's user can
/// read it all the same). Each with no `--payload-out` and with a separate
/// one, which is then not written. The file keeps its bytes. And a valid
/// payload file another open file holds locked exclusively, which the lock
/// probe cannot tell apart: refused as such (review C100).
#[test]
fn the_demo_ends_a_pairing_whose_payload_in_file_cannot_be_read() {
    let files = directory("unreadable-x");
    std::fs::create_dir_all(files.join("a-directory")).unwrap();
    let locked = files.join("locked");
    let peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    write_whole(&locked, peer.payload().unwrap());
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().read(true).share_mode(0).open(&locked).unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o200)).unwrap();
    }
    let mut inputs = vec![files.join("a-directory")];
    // A FIFO (Unix), which neither the read nor the lock probe of round 43
    // opens: opened with no writer, it would wait without end.
    #[cfg(unix)]
    if Command::new("mkfifo").arg(files.join("a-fifo")).status().is_ok_and(|status| status.success()) {
        inputs.push(files.join("a-fifo"));
    } else {
        eprintln!("not run: no FIFO could be made here");
    }
    if std::fs::File::open(&locked).is_err() {
        inputs.push(locked.clone());
    } else {
        eprintln!("not run: {} can be read here all the same", locked.display());
    }
    let output = files.join("out");
    for (i, input) in inputs.iter().enumerate() {
        for with_output in [false, true] {
            let dir = directory(&format!("unreadable-{i}-{with_output}"));
            let mut arguments = vec!["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", input.to_str().unwrap()];
            if with_output {
                arguments.extend(["--payload-out", output.to_str().unwrap()]);
            }
            let run = demo(&arguments);
            let (shown, errors) = (text(&run.stdout), text(&run.stderr));
            // The demo's ordinary error exit, not a panic's.
            assert_eq!(run.status.code(), Some(1), "{arguments:?}: {shown}{errors}");
            assert!(errors.contains("cannot read") && errors.contains("usage:"), "{arguments:?}: {errors}");
            assert!(shown.is_empty() && !output.exists(), "{arguments:?}: {shown}");
            assert!(holds_no_pair(&dir) && !dir.join("bind").exists(), "{arguments:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    #[cfg(windows)]
    drop(held);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert_eq!(std::fs::read(&locked).unwrap(), peer.payload().unwrap());
    // A valid payload file that another open file holds locked, exclusively:
    // the lock probe cannot take its shared lock, so the file cannot be told
    // apart from the endpoint's own files, and the pairing ends with words
    // that say so, nothing bound or stored (review C100; on Unix the lock is
    // advisory, and the file could be read).
    let dir = directory("unreadable-locked");
    let lock = std::fs::File::open(&locked).unwrap();
    lock.lock().unwrap();
    let run = demo(&["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-in", locked.to_str().unwrap()]);
    let (shown, errors) = (text(&run.stdout), text(&run.stderr));
    assert_eq!(run.status.code(), Some(1), "{shown}{errors}");
    assert!(errors.contains("could not be verified to be outside endpoint storage") && errors.contains("usage:"), "{errors}");
    assert!(shown.is_empty() && holds_no_pair(&dir) && !dir.join("bind").exists(), "{shown}");
    drop(lock);
    assert_eq!(std::fs::read(&locked).unwrap(), peer.payload().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// Spec 01, "The channel": "A payload generated by this in-person ceremony
/// MUST NOT be sent on a network bearer" (review C92). A payload file on a
/// network share is sent to the share's server as it is written, and one
/// read from a share came over the network. So `--payload-out` and
/// `--payload-in` on a share are refused with the usage and the ordinary
/// error exit, before the store is opened (its directory is not even made),
/// anything is bound or any file is written or read: a path that names a
/// share, as `\\localhost\C$\...` (this machine's own administrative share),
/// `\\?\UNC\...` and `\\.\UNC\...`, either option alone, each with the
/// other on this machine, and both on the share (review C103); and a relative
/// path from a working directory on the share, which resolves to it (run
/// where the share can be used, so that a demo without the refusal would
/// use it). The peer's file keeps its bytes. Controls: the same files by
/// this machine's own paths, one of them in the `\\?\C:\` form, pair. What
/// the standard library cannot show (a network file system the system
/// presents as local; a network mount on Unix) is recorded at `on_a_share`
/// in the demo. A drive letter mapped to the share was checked by hand
/// (round 44: refused, resolved to the share); a test does not map one.
#[cfg(windows)]
#[test]
fn the_demo_puts_no_payload_file_on_a_network_share() {
    use std::ffi::OsStr;
    let files = directory("share-x");
    std::fs::create_dir_all(&files).unwrap();
    let peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    let (input, output) = (files.join("peer"), files.join("out"));
    write_whole(&input, peer.payload().unwrap());
    let forms = |path: &std::path::Path| -> Vec<PathBuf> {
        let shared = through_share(path).unwrap().to_str().unwrap().to_string();
        let rest = shared.trim_start_matches(r"\\");
        vec![PathBuf::from(&shared), PathBuf::from(format!(r"\\?\UNC\{rest}")), PathBuf::from(format!(r"\\.\UNC\{rest}"))]
    };
    let mut cases: Vec<(Vec<&OsStr>, PathBuf)> = Vec::new();
    let (outputs, inputs) = (forms(&output), forms(&input));
    for (shared_output, shared_input) in outputs.iter().zip(&inputs) {
        cases.push((vec![OsStr::new("--payload-out"), shared_output.as_os_str()], files.clone()));
        cases.push((vec![OsStr::new("--payload-out"), output.as_os_str(), OsStr::new("--payload-in"), shared_input.as_os_str()], files.clone()));
        cases.push((vec![OsStr::new("--payload-in"), shared_input.as_os_str()], files.clone()));
        cases.push((vec![OsStr::new("--payload-out"), shared_output.as_os_str(), OsStr::new("--payload-in"), input.as_os_str()], files.clone()));
        // Both on the share (review C103).
        cases.push((vec![OsStr::new("--payload-out"), shared_output.as_os_str(), OsStr::new("--payload-in"), shared_input.as_os_str()], files.clone()));
    }
    let shared_files = through_share(&files).unwrap();
    if shared_files.join("peer").is_file() {
        cases.push((vec![OsStr::new("--payload-out"), OsStr::new("out")], shared_files.clone()));
        cases.push((vec![OsStr::new("--payload-in"), OsStr::new("peer")], shared_files.clone()));
    } else {
        eprintln!("not run: no administrative share of {} here", files.display());
    }
    for (i, (options, cwd)) in cases.iter().enumerate() {
        let dir = directory(&format!("share-{i}"));
        let mut arguments = vec![OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1")];
        arguments.extend(options);
        let case = format!("{options:?} in {}", cwd.display());
        let run = demo_with_in(&arguments, "", cwd);
        let (shown, errors) = (text(&run.stdout), text(&run.stderr));
        // The demo's ordinary error exit, not a panic's.
        assert_eq!(run.status.code(), Some(1), "{case}: {shown}{errors}");
        assert!(errors.contains("is on a network share") && errors.contains("usage:"), "{case}: {errors}");
        assert!(shown.is_empty() && !dir.exists() && !output.exists(), "{case}: {shown}");
        assert_eq!(std::fs::read(&input).unwrap(), peer.payload().unwrap(), "{case}");
    }
    // Controls: this machine's own paths, `\\?\C:\...` among them.
    let verbatim = PathBuf::from(format!(r"\\?\{}", output.display()));
    let dir = directory("share-control");
    let arguments = [OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-out"), verbatim.as_os_str(), OsStr::new("--payload-in"), input.as_os_str()];
    let run = demo_with_in(&arguments, "", &files);
    let shown = text(&run.stdout);
    assert!(run.status.success(), "{shown}{}", text(&run.stderr));
    assert!(reports_one_pair(shown.lines(), Form::Text) && holds_a_pair(&dir), "{shown}");
    assert!(shows_payload(shown.lines(), &std::fs::read(&output).unwrap()), "{shown}");
    assert_eq!(std::fs::read(&input).unwrap(), peer.payload().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// Spec 01, "The channel", on Linux (review C98, C101): a payload file on a
/// file system the process's mount table names as a network one is neither
/// written nor read. In the directory `MDP_TEST_NETWORK_DIR` names (a
/// harness mounts it from the network, sshfs in this round's Docker run; not
/// run where it is not given): `--payload-out` there, `--payload-in` there
/// (inert bytes), both, and `--payload-in` by a relative name from a
/// working directory there, are each refused with the usage and the
/// ordinary error exit before the store is made; nothing is written there,
/// and the inert file keeps its bytes; so is `--payload-out` a link there to
/// a local file (the payload file would replace the link, its temporary
/// made there). And a `--payload-in` name in a local
/// directory, not there when the demo starts, that appears once its payload
/// is published as a symbolic link to the inert file on the network (review
/// C98's sequence): the wait for it reads nothing from there and ends the
/// pairing with a refusal that says why, nothing stored (without the guard
/// at every read, the inert bytes would be read and rejected, and the demo
/// would wait for typed text). Control: a pairing through payload files on
/// a tmpfs (`/dev/shm`, where the mount table shows it as one), which is
/// local, is not refused, and pairs.
#[cfg(target_os = "linux")]
#[test]
fn the_demo_uses_no_payload_file_on_a_network_mount() {
    use std::ffi::OsStr;
    let inert = b"inert bytes, not a payload".to_vec();
    match std::env::var_os("MDP_TEST_NETWORK_DIR").map(PathBuf::from) {
        Some(net) => {
            let net = net.join(format!("demo-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&net);
            std::fs::create_dir_all(&net).unwrap();
            let (peer, out) = (net.join("peer"), net.join("out"));
            std::fs::write(&peer, &inert).unwrap();
            let cases: Vec<(Vec<&OsStr>, PathBuf)> = vec![
                (vec![OsStr::new("--payload-out"), out.as_os_str()], net.clone()),
                (vec![OsStr::new("--payload-in"), peer.as_os_str()], net.clone()),
                (vec![OsStr::new("--payload-out"), out.as_os_str(), OsStr::new("--payload-in"), peer.as_os_str()], net.clone()),
                (vec![OsStr::new("--payload-in"), OsStr::new("peer")], net.clone()),
            ];
            for (i, (options, cwd)) in cases.iter().enumerate() {
                let dir = directory(&format!("network-{i}"));
                let mut arguments = vec![OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1")];
                arguments.extend(options);
                let case = format!("{options:?} in {}", cwd.display());
                let run = demo_with_in(&arguments, "", cwd);
                let (shown, errors) = (text(&run.stdout), text(&run.stderr));
                assert_eq!(run.status.code(), Some(1), "{case}: {shown}{errors}");
                assert!(errors.contains("is on a network share or a file system mounted from the network") && errors.contains("usage:"), "{case}: {errors}");
                assert!(shown.is_empty() && !dir.exists() && !out.exists(), "{case}: {shown}");
                assert_eq!(std::fs::read(&peer).unwrap(), inert, "{case}");
            }
            // `--payload-out` a link on the network to a local file: the
            // payload file would replace the link, its temporary made on the
            // network, so the directory is asked too.
            let local = directory("network-local");
            std::fs::create_dir_all(&local).unwrap();
            std::fs::write(local.join("target"), b"local").unwrap();
            std::os::unix::fs::symlink(local.join("target"), net.join("link")).unwrap();
            let dir = directory("network-link");
            let run = demo(&[OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-out"), net.join("link").as_os_str()]);
            let (shown, errors) = (text(&run.stdout), text(&run.stderr));
            assert_eq!(run.status.code(), Some(1), "{shown}{errors}");
            // Refused as on a network, or as not shown not to be (sshfs here
            // does not let this user read a link back: the link itself then
            // cannot be resolved).
            assert!(errors.contains("on a network share or a file system mounted from the network"), "{errors}");
            assert!(shown.is_empty() && !dir.exists(), "{shown}");
            assert!(std::fs::symlink_metadata(net.join("link")).is_ok_and(|link| link.file_type().is_symlink()));
            assert_eq!(std::fs::read(local.join("target")).unwrap(), b"local");
            let _ = std::fs::remove_dir_all(&local);
            // review C98's sequence: the name appears later, as a link to the
            // network.
            let exchange = directory("network-exchange");
            std::fs::create_dir_all(&exchange).unwrap();
            let dir = directory("network-later");
            let (log_out, log_err) = (exchange.with_extension("out"), exchange.with_extension("err"));
            let mut child = Command::new(env!("CARGO_BIN_EXE_mdp-demo"))
                .arg("pair")
                .arg(&dir)
                .args(["--bind", "127.0.0.1", "--allow-v1", "--payload-in"])
                .arg(exchange.join("peer"))
                .stdin(Stdio::null())
                .stdout(std::fs::File::create(&log_out).unwrap())
                .stderr(std::fs::File::create(&log_err).unwrap())
                .spawn()
                .unwrap();
            let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !text(&std::fs::read(&log_out).unwrap()).contains("payload: ") && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            std::os::unix::fs::symlink(&peer, exchange.join("peer")).unwrap();
            let status = ended(&mut child, std::time::Duration::from_secs(10));
            let _ = child.kill();
            let (shown, errors) = (text(&std::fs::read(&log_out).unwrap()), text(&std::fs::read(&log_err).unwrap()));
            assert!(shown.contains("payload: "), "{shown}{errors}");
            assert_eq!(status.and_then(|s| s.code()), Some(1), "{shown}{errors}");
            assert!(errors.contains("cannot read") && errors.contains("is on a network share or a file system mounted from the network"), "{shown}{errors}");
            assert!(!shown.lines().any(|line| line.starts_with("payload rejected")) && reports_no_pair(shown.lines()) && holds_no_pair(&dir), "{shown}{errors}");
            assert_eq!(std::fs::read(&peer).unwrap(), inert);
            for path in [&exchange, &dir, &net] {
                let _ = std::fs::remove_dir_all(path);
            }
            let _ = (std::fs::remove_file(&log_out), std::fs::remove_file(&log_err));
        }
        None => eprintln!("not run: MDP_TEST_NETWORK_DIR names no network directory here"),
    }
    // Control: a tmpfs is local.
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    if table.lines().any(|line| line.split(' ').nth(4) == Some("/dev/shm") && line.contains(" - tmpfs ")) {
        let files = PathBuf::from("/dev/shm").join(format!("mdp-demo-test-{}-tmpfs", std::process::id()));
        let _ = std::fs::remove_dir_all(&files);
        std::fs::create_dir_all(&files).unwrap();
        let mut peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
        write_whole(&files.join("peer"), peer.payload().unwrap());
        let dir = directory("network-tmpfs");
        let (out, given) = (files.join("out"), files.join("peer"));
        let arguments = ["pair", dir.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1", "--payload-out", out.to_str().unwrap(), "--payload-in", given.to_str().unwrap()];
        let run = demo_with_in(&arguments, "", &files);
        let shown = text(&run.stdout);
        assert!(run.status.success(), "{shown}{}", text(&run.stderr));
        assert!(reports_one_pair(shown.lines(), Form::Text) && holds_a_pair(&dir), "{shown}");
        let own = std::fs::read(files.join("out")).unwrap();
        assert!(shows_payload(shown.lines(), &own), "{shown}");
        assert!(peer.complete(&own).is_ok(), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&files);
    } else {
        eprintln!("not run: /dev/shm is not a tmpfs here");
    }
}

/// Spec 06, rule 8: "The endpoint does not delete, rename, move, mark or
/// rewrite a file it was given", for what the endpoint itself writes, not
/// only `--payload-out` (review C93). `pair` writes `bind` and `port` in its
/// directory in place, or removes `port` (`--no-keep-port`), and opening
/// its store removes what the store left there (a last address with no
/// pair). So a `--payload-in` that is the endpoint's directory, a file in
/// it or under it, or one of its files by another name, is refused with
/// the usage and the ordinary error exit, before anything is bound or
/// published, with no `--payload-out` at all; the given file, read after the
/// demo has ended by the path given and by its own, has the peer's bytes it
/// was given (a valid payload, so that a demo without the guard pairs from
/// it, as the review's sequence shows), and nothing is stored. The paths: `port`
/// with `--no-keep-port` (the review's sequence) and kept; `bind`; a last address
/// with no pair (`pair-9.addr`); the directory itself; a file under it;
/// `port` relative to the directory as working directory; a hard link
/// outside it to `port` and to `bind` (on Unix told by device and inode, on
/// Windows by the lock probe); a link outside it to the directory (a
/// junction on Windows; a symbolic link on Unix) and, on Unix, a symbolic
/// link to `port`; `port` in a directory not there yet (made by the store,
/// then refused); and, on Linux, a file in a bind mount of a directory under
/// it (review C95; made in a mount namespace of the demo's own where
/// `unshare` lets this user, else not run; the mounted input then keeps its
/// bytes, review C102). Opening the store removes its temporary files and a
/// last address with no pair (review C99): an entry of those names, given as
/// either option, by the directory's path or through a link to it, is
/// refused before the store is opened, and is there afterwards; on Unix
/// also when it is a symbolic link to a file outside the directory (still
/// that link afterwards). Control: a copy of `port`
/// outside the directory, the same bytes in another file, pairs, and keeps
/// its bytes.
#[test]
fn the_demo_writes_no_file_it_was_given_as_payload_in() {
    use std::ffi::OsStr;
    let files = directory("given-x");
    std::fs::create_dir_all(&files).unwrap();
    let peer = mdp::pairing::Ceremony::start_v1(0, &[]).unwrap();
    let original = peer.payload().unwrap().to_vec();
    let made = |dir: &std::path::Path| {
        std::fs::create_dir_all(dir.join("exchange")).unwrap();
        // On Unix the store opens only a directory no other user can reach.
        #[cfg(unix)]
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    };
    let link = files.join("link");
    // (what, the file made in the directory with the peer's bytes, the
    // `--payload-in` given, the working directory, more options, whether
    // the directory is made first)
    type Case = (&'static str, Option<&'static str>, Box<dyn Fn(&std::path::Path) -> PathBuf>, Option<&'static str>, bool);
    let mut cases: Vec<Case> = vec![
        ("port, not kept", Some("port"), Box::new(|dir| dir.join("port")), Some("--no-keep-port"), true),
        ("port, kept", Some("port"), Box::new(|dir| dir.join("port")), None, true),
        ("bind", Some("bind"), Box::new(|dir| dir.join("bind")), None, true),
        ("a last address with no pair", Some("pair-9.addr"), Box::new(|dir| dir.join("pair-9.addr")), None, true),
        ("the directory", None, Box::new(|dir| dir.to_path_buf()), None, true),
        ("under it", Some("exchange/peer"), Box::new(|dir| dir.join("exchange").join("peer")), None, true),
        ("relative", Some("port"), Box::new(|_| PathBuf::from("port")), None, true),
        ("a directory not there yet", None, Box::new(|dir| dir.join("port")), None, false),
    ];
    let (port_link, bind_link) = (files.join("port-link"), files.join("bind-link"));
    let (port_hard, bind_hard) = (port_link.clone(), bind_link.clone());
    cases.push(("a hard link to port", Some("port"), Box::new(move |_| port_hard.clone()), None, true));
    cases.push(("a hard link to bind", Some("bind"), Box::new(move |_| bind_hard.clone()), Some("--no-keep-port"), true));
    let through = link.clone();
    cases.push(("a link to the directory", Some("port"), Box::new(move |_| through.join("port")), None, true));
    #[cfg(unix)]
    {
        let symbolic = files.join("port-symlink");
        cases.push(("a symbolic link to port", Some("port"), Box::new(move |_| symbolic.clone()), Some("--no-keep-port"), true));
    }
    for (i, (what, made_file, given, more, make)) in cases.iter().enumerate() {
        let dir = directory(&format!("given-{i}"));
        if *make {
            made(&dir);
        }
        if let Some(name) = made_file {
            write_whole(&dir.join(name), &original);
        }
        let given = given(&dir);
        match *what {
            "a hard link to port" => std::fs::hard_link(dir.join("port"), &given).unwrap(),
            "a hard link to bind" => std::fs::hard_link(dir.join("bind"), &given).unwrap(),
            "a link to the directory" => {
                #[cfg(windows)]
                {
                    let made = Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(&link).arg(&dir).output().unwrap();
                    assert!(made.status.success(), "{}{}", text(&made.stdout), text(&made.stderr));
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&dir, &link).unwrap();
            }
            #[cfg(unix)]
            "a symbolic link to port" => std::os::unix::fs::symlink(dir.join("port"), &given).unwrap(),
            _ => {}
        }
        let mut arguments = vec![OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-in"), given.as_os_str()];
        arguments.extend(more.map(OsStr::new));
        let cwd = if *what == "relative" { dir.clone() } else { files.clone() };
        let run = demo_with_in(&arguments, "", &cwd);
        let (shown, errors) = (text(&run.stdout), text(&run.stderr));
        let case = format!("{what}: --payload-in {}", given.display());
        // The demo's ordinary error exit, not a panic's.
        assert_eq!(run.status.code(), Some(1), "{case}: {shown}{errors}");
        assert!(errors.contains("own directory") && errors.contains("usage:"), "{case}: {errors}");
        let stored = pair_entries(&dir);
        assert!(shown.is_empty() && (stored.is_empty() || *made_file == Some("pair-9.addr") && stored == ["pair-9.addr"]), "{case}: {shown}{stored:?}");
        if let Some(name) = made_file {
            assert_eq!(std::fs::read(cwd.join(&given)).unwrap(), original, "{case}");
            assert_eq!(std::fs::read(dir.join(name)).unwrap(), original, "{case}");
        }
        assert!(made_file.is_some_and(|name| name == "bind") || !dir.join("bind").exists(), "{case}: bound");
        assert!(made_file.is_some_and(|name| name == "port") || !dir.join("port").exists(), "{case}: bound");
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&link);
        for path in [&port_link, &bind_link, &files.join("port-symlink")] {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    // Review C99: opening the store removes its own temporary files and a
    // last address with no pair. An entry of those names given as either
    // option, by the directory's own path or through a link to the directory
    // (a junction on Windows, a symbolic link on Unix), is refused before the
    // store is opened (it makes no `lock`): the entry is there afterwards, a
    // symbolic link still the same link, and what it leads to keeps its
    // bytes. As a plain file (`--payload-out`: refused before, removed by the
    // store's opening at HEAD; runs on Windows) and, on Unix, as a symbolic
    // link to a file outside the directory (the review's sequence: what the link
    // leads to is outside, so only the entry tells).
    let outside = files.join("outside");
    write_whole(&outside, &original);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut cleanup_cases: Vec<(&str, bool, &str, bool)> =
        vec![("pair-9.addr", false, "--payload-out", false), ("address.key.tmp", false, "--payload-out", false), ("pair-9.addr", false, "--payload-out", true)];
    #[cfg(unix)]
    cleanup_cases.extend([
        ("pair-9.addr", true, "--payload-in", false),
        ("pair-9.addr", true, "--payload-in", true),
        ("pair-1.state.tmp", true, "--payload-in", false),
        ("pair-9.addr", true, "--payload-out", false),
    ]);
    for (i, (name, linked, flag, aliased)) in cleanup_cases.into_iter().enumerate() {
        let dir = directory(&format!("given-cleanup-{i}"));
        made(&dir);
        let at = dir.join(name);
        if linked {
            #[cfg(unix)]
            std::os::unix::fs::symlink(&outside, &at).unwrap();
        } else {
            write_whole(&at, &original);
        }
        if aliased {
            #[cfg(windows)]
            {
                let made = Command::new("cmd").arg("/C").arg("mklink").arg("/J").arg(&link).arg(&dir).output().unwrap();
                assert!(made.status.success(), "{}{}", text(&made.stdout), text(&made.stderr));
            }
            #[cfg(unix)]
            std::os::unix::fs::symlink(&dir, &link).unwrap();
        }
        let given = if aliased { link.join(name) } else { at.clone() };
        let case = format!("{flag} {} (a link: {linked})", given.display());
        let run = demo_with_in(&[OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new(flag), given.as_os_str()], "", &files);
        let (shown, errors) = (text(&run.stdout), text(&run.stderr));
        assert_eq!(run.status.code(), Some(1), "{case}: {shown}{errors}");
        assert!(errors.contains("own directory") && shown.is_empty(), "{case}: {shown}{errors}");
        assert!(!dir.join("lock").exists() && !dir.join("bind").exists(), "{case}: the store was opened");
        if linked {
            #[cfg(unix)]
            assert_eq!(std::fs::read_link(&at).unwrap(), outside, "{case}");
        } else {
            assert_eq!(std::fs::read(&at).unwrap(), original, "{case}");
        }
        assert_eq!(std::fs::read(&outside).unwrap(), original, "{case}");
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }
    // review C95 for `--payload-in`: a file in a bind mount of `exchange`
    // alone (Linux).
    #[cfg(target_os = "linux")]
    {
        let dir = directory("given-mount");
        made(&dir);
        write_whole(&dir.join("exchange").join("peer"), &original);
        let mount = directory("given-mount-at");
        std::fs::create_dir_all(&mount).unwrap();
        let (out, err) = (files.join("mount.out"), files.join("mount.err"));
        let script = r#"mount --bind "$1" "$2" && echo mounted >&2 && shift 2 && exec "$@""#;
        let child = Command::new("unshare")
            .args(["-r", "-m", "sh", "-c", script, "sh"])
            .arg(dir.join("exchange"))
            .arg(&mount)
            .arg(env!("CARGO_BIN_EXE_mdp-demo"))
            .arg("pair")
            .arg(&dir)
            .args(["--bind", "127.0.0.1", "--allow-v1", "--payload-in"])
            .arg(mount.join("peer"))
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .spawn();
        match child {
            Ok(mut child) => {
                let status = ended(&mut child, std::time::Duration::from_secs(30));
                let _ = child.kill();
                let (shown, errors) = (text(&std::fs::read(&out).unwrap()), text(&std::fs::read(&err).unwrap()));
                if errors.lines().any(|line| line == "mounted") {
                    assert_eq!(status.and_then(|s| s.code()), Some(1), "{shown}{errors}");
                    assert!(errors.contains("own directory") && shown.is_empty(), "{shown}{errors}");
                    assert!(holds_no_pair(&dir) && !dir.join("bind").exists(), "{shown}{errors}");
                    // The mounted input keeps its bytes (review C102): read
                    // through its backing file here, the mount being the
                    // demo's namespace's.
                    assert_eq!(std::fs::read(dir.join("exchange/peer")).unwrap(), original, "{shown}{errors}");
                } else {
                    eprintln!("not run: no bind mount could be made here: {errors}");
                }
            }
            Err(error) => eprintln!("not run: unshare: {error}"),
        }
        let _ = std::fs::remove_dir(&mount);
        let _ = std::fs::remove_dir_all(&dir);
    }
    // Control: a copy of `port` outside the directory is another file, with
    // the same bytes: it pairs, keeps its bytes, and `port` is the port.
    let dir = directory("given-copy");
    made(&dir);
    write_whole(&dir.join("port"), &original);
    let copy = files.join("copy-of-port");
    write_whole(&copy, &original);
    let run = demo_with_in(&[OsStr::new("pair"), dir.as_os_str(), OsStr::new("--bind"), OsStr::new("127.0.0.1"), OsStr::new("--allow-v1"), OsStr::new("--payload-in"), copy.as_os_str()], "", &files);
    let shown = text(&run.stdout);
    assert!(run.status.success(), "{shown}{}", text(&run.stderr));
    assert!(reports_one_pair(shown.lines(), Form::Text) && holds_a_pair(&dir), "{shown}");
    assert_eq!(std::fs::read(&copy).unwrap(), original);
    assert!(std::fs::read_to_string(dir.join("port")).unwrap().parse::<u16>().is_ok());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// `prefix` and then a character that is not Unicode: on Windows an unpaired
/// UTF-16 surrogate, on Unix the byte `0xff`. Either is a valid file name.
#[cfg(any(windows, unix))]
fn not_unicode(prefix: &str) -> std::ffi::OsString {
    #[cfg(windows)]
    let name = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&prefix.encode_utf16().chain([0xD800]).collect::<Vec<u16>>())
    };
    #[cfg(unix)]
    let name = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec([prefix.as_bytes(), &[0xff]].concat())
    };
    assert!(name.to_str().is_none());
    name
}

/// Line breaks, and then what would pass for a second pairing's event, for
/// the name of a store directory (review C26). On Unix line feeds and the
/// event as the demo prints it; on Windows, whose file names hold no
/// character below U+0020 and no `:`, NEL and the line separator.
#[cfg(unix)]
const FORGED: &str = "\nevent: paired peer=2 side=lo\nend";
#[cfg(windows)]
const FORGED: &str = "\u{85}event paired peer=2 side=lo\u{2028}end";

/// `text` as the demo prints a name the operator gave: each control
/// character, and U+2028 and U+2029, as the text of its escape.
#[cfg(any(windows, unix))]
fn escaped(text: &str) -> String {
    let escape = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    text.chars().map(|c| if escape(c) { c.escape_unicode().to_string() } else { c.to_string() }).collect()
}

/// What the operator gives the demo, printed in an error, stays on the
/// line it is printed in: a store directory, a `--payload-out` file and the
/// value of each option that takes text, each with a line feed and a
/// second pairing's event in it (a store directory's name, which on
/// Windows cannot hold a line feed, with those of `FORGED`), are refused
/// with the ordinary error exit; no line of either output is that event,
/// and the error shows the line breaks escaped (review C26). Nothing is
/// paired; loopback only. The `--payload-in` file a peer never writes is
/// named in an error only after a fixed wait of 60 seconds, and is not
/// run here.
#[cfg(any(windows, unix))]
#[test]
fn the_demo_prints_no_line_break_the_operator_gave() {
    use std::ffi::OsString;
    const EVENT: &str = "\nevent: paired peer=2 side=lo";
    let files = directory("forged-x");
    std::fs::create_dir_all(&files).unwrap();
    let file = files.join("file");
    std::fs::write(&file, b"a file, not a directory").unwrap();
    let store = directory("forged");
    let unused = directory("forged-unused");
    let path = |p: &std::path::Path, more: &str| {
        let mut p = p.as_os_str().to_owned();
        p.push(more);
        p
    };
    // A store directory whose name has the line breaks of `FORGED`.
    let own = PathBuf::from(path(&directory("forged-own"), FORGED));
    let _ = std::fs::remove_dir_all(&own);
    // A store under a regular file; a payload file under a directory that
    // is not there; a payload file in the store's own directory; a payload
    // file whose temporary file cannot be made (on Windows the name is not
    // a valid one) or that cannot be renamed over the directory of its name
    // (Unix).
    let out = files.join(format!("out{EVENT}"));
    #[cfg(unix)]
    std::fs::create_dir_all(&out).unwrap();
    let bind = ["--bind", "127.0.0.1", "--allow-v1"];
    let cases: Vec<(Vec<OsString>, &str, &str)> = vec![
        (vec!["pair".into(), path(&file, &format!("{}x{EVENT}", std::path::MAIN_SEPARATOR)), bind[0].into(), bind[1].into()], "cannot open", EVENT),
        (
            vec!["pair".into(), store.clone().into(), bind[0].into(), bind[1].into(), "--payload-out".into(), path(&files, &format!("{EVENT}{}out", std::path::MAIN_SEPARATOR))],
            "cannot write",
            EVENT,
        ),
        (vec!["pair".into(), own.clone().into(), bind[0].into(), bind[1].into(), "--payload-out".into(), own.join("out").into()], "own directory", FORGED),
        (vec!["pair".into(), store.clone().into(), bind[0].into(), bind[1].into(), "--payload-out".into(), out.clone().into()], "cannot write", EVENT),
        (vec!["pair".into(), unused.clone().into(), bind[0].into(), format!("x{EVENT}").into()], "not an IP address", EVENT),
        (vec!["pair".into(), unused.clone().into(), "--port".into(), format!("1{EVENT}").into()], "not a port", EVENT),
        (vec!["pair".into(), unused.clone().into(), "--gate-wait".into(), format!("1{EVENT}").into()], "not a number", EVENT),
        (vec!["pair".into(), unused.clone().into(), "--initiation-timeout".into(), format!("1{EVENT}").into()], "not a number", EVENT),
        (vec!["pair".into(), unused.clone().into(), format!("--x{EVENT}").into()], "unknown option", EVENT),
        (vec!["pair".into(), unused.clone().into(), bind[0].into(), not_unicode(EVENT)], "not Unicode", EVENT),
    ];
    for (arguments, error, given) in cases {
        let run = demo(&arguments);
        let (shown, errors) = (text(&run.stdout), text(&run.stderr));
        // The demo's ordinary error exit, not a panic's.
        assert_eq!(run.status.code(), Some(1), "{arguments:?}: {errors}");
        assert!(errors.lines().any(|line| line.contains(error) && line.contains(&escaped(given))), "{arguments:?}: {errors}");
        for line in shown.lines().chain(errors.lines()) {
            assert!(!line.starts_with("event: paired") && !line.starts_with("paired:"), "{arguments:?}: {shown}\n{errors}");
        }
        assert!(!unused.exists(), "{arguments:?}");
        // Nothing stored by this run, checked before the next runs.
        assert!(!store.exists() || holds_no_pair(&store), "{arguments:?}");
        assert!(!own.exists() || holds_no_pair(&own), "{arguments:?}");
        assert!(!own.join("out").exists(), "{arguments:?}");
    }
    assert!(holds_no_pair(&store) && !own.join("out").exists());
    for dir in [files, store, own] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Paths are taken as the system gives them: a store directory, a
/// `--payload-in` file and a `--payload-out` file whose names are not
/// Unicode pair as any others do. An argument that must be text (the
/// command, an option, an address, a number) and is not Unicode is refused
/// with the usage and the ordinary error exit, not a panic, and nothing is
/// bound (review C23). Where the system refuses to make a file with such a
/// name (macOS: "Illegal byte sequence"), no user has one: the pairing then
/// runs with names that are Unicode but not ASCII, and says so.
#[cfg(any(windows, unix))]
#[test]
fn the_demo_takes_paths_that_are_not_unicode() {
    use std::ffi::OsString;
    let files = directory("not-unicode-x");
    std::fs::create_dir_all(&files).unwrap();
    let probe = files.join(not_unicode("probe-"));
    let unicode_only = match std::fs::write(&probe, b"") {
        Ok(()) => {
            std::fs::remove_file(&probe).unwrap();
            false
        }
        // 92 is macOS's EILSEQ. Any other error, or another system, fails.
        Err(error) if cfg!(target_os = "macos") && error.raw_os_error() == Some(92) => {
            eprintln!("not run: a file name must be Unicode here, so the paths of this pairing are");
            true
        }
        Err(error) => panic!("{error}"),
    };
    let named = |prefix: &str| if unicode_only { OsString::from(format!("{prefix}\u{e9}")) } else { not_unicode(prefix) };
    let mut dir = directory("not-unicode").into_os_string();
    // Line breaks in the name too, and a second pairing's event after one
    // (review C26).
    dir.push(FORGED);
    dir.push(named("-"));
    let dir = PathBuf::from(dir);
    let _ = std::fs::remove_dir_all(&dir);
    // On Windows two names that differ only in the unpaired surrogate, so
    // that a comparison of their lossy text (`p` and U+FFFD for both) would
    // take two files for one (review C82).
    #[cfg(windows)]
    let (input, output) = {
        use std::os::windows::ffi::OsStringExt;
        let name = |u| std::ffi::OsString::from_wide(&[u16::from(b'p'), u]);
        (files.join(name(0xd800)), files.join(name(0xd801)))
    };
    #[cfg(not(windows))]
    let (input, output) = (files.join(named("in-")), files.join(named("out-")));
    let peer = longest_peer();
    write_whole(&input, peer.payload().unwrap());
    let arguments: Vec<OsString> = vec![
        "pair".into(),
        dir.clone().into(),
        "--bind".into(),
        "127.0.0.1".into(),
        "--allow-v1".into(),
        "--payload-in".into(),
        input.clone().into(),
        "--payload-out".into(),
        output.clone().into(),
    ];
    let run = demo_with(&arguments, "");
    let shown = text(&run.stdout);
    assert!(run.status.success(), "{shown}\n{}", text(&run.stderr));
    assert!(shown.lines().any(|line| line.starts_with("event: paired peer=1 ")), "{shown}");
    // One pair, one event: the directory's name is printed with its line
    // breaks escaped, on the line that names it.
    assert_eq!(shown.lines().filter(|line| line.starts_with("event: paired ")).count(), 1, "{shown}");
    assert!(reports_one_pair(shown.lines(), Form::Text), "{shown}");
    assert!(shown.lines().any(|line| line.starts_with("paired: ") && line.contains(&escaped(FORGED))), "{shown}");
    assert!(!shown.lines().any(|line| line.starts_with("payload rejected")), "{shown}");
    assert!(holds_a_pair(&dir), "{shown}");
    let printed = shown.lines().find_map(|line| line.strip_prefix("payload: ")).unwrap_or_else(|| panic!("{shown}"));
    let bytes = std::fs::read(&output).unwrap();
    assert_eq!(base64url(&bytes), printed, "{shown}");
    assert!(shows_payload(shown.lines(), &bytes), "{shown}");
    // The peer's file, beside it, keeps its bytes (review C82).
    assert_eq!(std::fs::read(&input).unwrap(), peer.payload().unwrap(), "{shown}");

    let refused = directory("not-unicode-refused");
    // The directory stands as a token in the table and is given to the
    // demo as the system path it is, which need not be Unicode: the
    // temporary directory may not be (review C24).
    let path = "<store>";
    let operand = |s: &&str| if *s == path { refused.as_os_str().to_owned() } else { OsString::from(*s) };
    let bind = ["--bind", "127.0.0.1", "--allow-v1"];
    let cases: [(&str, &[&str], &str, &[&str]); 7] = [
        ("", &[], "pair", &[path]),
        ("pair", &[path], "", &[]),
        ("pair", &[path, bind[0]], "", &[]),
        ("pair", &[path, bind[0], bind[1], "--port"], "", &[]),
        ("pair", &[path, bind[0], bind[1], "--events"], "", &[]),
        ("run", &[path, bind[0], bind[1], "--initiation-timeout"], "", &[]),
        ("run", &[path, bind[0], bind[1], "--gate-wait"], "", &[]),
    ];
    for (before, between, word, after) in cases {
        // Every argument as given, the one that is not Unicode among them.
        let mut arguments: Vec<OsString> = if before.is_empty() { vec![] } else { vec![before.into()] };
        arguments.extend(between.iter().map(operand));
        arguments.push(not_unicode(word));
        arguments.extend(after.iter().map(operand));
        let run = demo(&arguments);
        let (shown, errors) = (text(&run.stdout), text(&run.stderr));
        // The demo's ordinary error exit, not a panic's.
        assert_eq!(run.status.code(), Some(1), "{arguments:?}: {errors}");
        assert!(errors.contains("not Unicode") && errors.contains("usage:"), "{arguments:?}: {errors}");
        assert!(!shown.contains("bound ") && !refused.exists(), "{arguments:?}: {shown}");
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&files);
}

/// Spec 01 check 12: a pairing takes no payload from the network. A payload
/// the receiver would accept, sent as a UDP packet to the socket `pair`
/// binds, as bytes and as text, gets no reply and makes no pair; the pairing
/// goes on, and the text typed completes it. Spec 01: "A payload generated
/// by this in-person ceremony MUST NOT be sent on a network bearer", so the
/// packets carry a fixture no ceremony generated (version 1, no hints, the
/// X25519 base point as `E`), never a live endpoint's payload (review C12).
/// The pair B makes is with A: A, given B's text, pairs too, and a datagram
/// A seals to a file B opens, which a record made from the fixture could not
/// (review C14).
#[test]
fn the_demo_takes_no_payload_from_the_network() {
    let (a, b) = (directory("network-a"), directory("network-b"));
    let wait = std::time::Duration::from_secs(10);
    let mut fixture = [0u8; 36];
    fixture[0] = 1;
    fixture[2] = 9;
    let fixture_text = base64url(&fixture);
    // The fixture is one a ceremony accepts; this ceremony's own payload is
    // never sent anywhere.
    assert!(mdp::pairing::Ceremony::start_v1(0, &[]).unwrap().complete(&fixture).is_ok());
    let (mut first, a_text) = a_peer(&a, &[]);
    let mut second = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1", "--allow-v1"]);
    let bound = second.wait_for("event: bound addr=", wait).unwrap_or_else(|| panic!("{}", second.shown()));
    let to: std::net::SocketAddr = bound["event: bound addr=".len()..].split(' ').next().unwrap().parse().unwrap();
    assert!(second.wait_for("Paste the peer's payload", wait).is_some(), "{}", second.shown());
    // Not the receiver's own payload, which it would reject as its own key.
    assert!(
        second.seen.iter().any(|line| line.strip_prefix("payload: ").is_some_and(|own| own != fixture_text)),
        "{}",
        second.shown()
    );
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(std::time::Duration::from_millis(500))).unwrap();
    socket.send_to(&fixture, to).unwrap();
    socket.send_to(fixture_text.as_bytes(), to).unwrap();
    let reply = socket.recv_from(&mut [0u8; 2048]);
    assert!(
        reply.as_ref().is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
        "{reply:?}"
    );
    assert!(second.wait_for("event: paired", std::time::Duration::from_millis(300)).is_none(), "{}", second.shown());
    assert!(holds_no_pair(&b));
    second.type_line(&a_text);
    assert!(second.wait_for("event: paired peer=1", wait).is_some(), "{}", second.shown());
    assert!(exited_ok(&mut second.child, wait), "{}", second.shown());
    assert!(second.reported_one_pair(wait), "{}", second.shown());
    // Nor is anything sent back once the pairing is made (review C5).
    let late = socket.recv_from(&mut [0u8; 2048]);
    assert!(late.as_ref().is_err_and(|e| matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)), "{late:?}");
    assert!(holds_a_pair(&b));
    // A's ceremony was open all the while B took its payload (review C51).
    assert!(first.offering(), "{}", first.shown());
    // B's record is with A, not from the fixture: A, given B's text on its
    // standard input, pairs, and B opens what A seals (review C14). B's
    // ceremony has ended by storing the record of this same pairing, made
    // from A's payload (spec 01, "Ceremony": "The order does not matter").
    let b_text = second.seen.iter().find_map(|s| s.strip_prefix("payload: ")).unwrap();
    first.type_line(b_text);
    assert!(exited_ok(&mut first.child, wait), "{}", first.shown());
    assert!(first.reported_one_pair(wait), "{}", first.shown());
    // The packet goes in A's fresh directory, under a name no state has,
    // and is removed with it (review C15).
    let sent = demo_with_in(&["run", a.to_str().unwrap()], "/file-out network-check check\n/quit\n", &a);
    assert!(sent.status.success() && text(&sent.stdout).contains("event: file_written peer=1"), "{}", text(&sent.stdout));
    let received = demo_with_in(&["run", b.to_str().unwrap()], "/file-in network-check\n/quit\n", &a);
    let shown = text(&received.stdout);
    assert!(received.status.success(), "{shown}");
    assert!(shown.lines().any(|line| line == "event: delivered peer=1 len=5 hex=636865636b via=file"), "{shown}");
    drop((first, second));
    for dir in [a, b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// An IPv4 address of this machine other than a loopback address: the one
/// the system would send from toward a documentation address. Connecting a
/// UDP socket sends nothing. `None` on a machine with no such route.
fn routable_ipv4() -> Option<std::net::Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

/// Another IPv4 address of this machine that the system sends UDP packets
/// to and from `first` for, to move to: 127.0.0.1 where the system lets loopback
/// and other addresses reach each other (Linux), or another address the
/// machine's name resolves to (some systems, Windows among them, refuse a
/// packet from a loopback address to any other). `None` if there is none.
fn second_address(first: std::net::Ipv4Addr) -> Option<std::net::Ipv4Addr> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
    let mut candidates = vec![std::net::Ipv4Addr::LOCALHOST];
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|n| n.trim().to_string()));
    if let Ok(name) = name {
        for address in (name.as_str(), 0).to_socket_addrs().into_iter().flatten() {
            if let IpAddr::V4(ip) = address.ip()
                && ip != first
                && !ip.is_unspecified()
                && !candidates.contains(&ip)
            {
                candidates.push(ip);
            }
        }
    }
    // Only whether the system sends between the two is asked: whether this
    // test's own process may receive is the firewall's business on some
    // systems, and says nothing of the demo's.
    let sends = |from: &UdpSocket, to: &UdpSocket| to.local_addr().is_ok_and(|to| from.send_to(b"probe", to).is_ok());
    candidates.into_iter().find(|ip| {
        let open = |ip: std::net::Ipv4Addr| UdpSocket::bind(SocketAddr::new(IpAddr::V4(ip), 0)).ok();
        let (Some(here), Some(there)) = (open(first), open(*ip)) else { return false };
        sends(&here, &there) && sends(&there, &here)
    })
}

/// A line that starts with `/` is a command. One the demo does not have (a
/// typing error, or a command an earlier version had) is refused, and never
/// becomes a line for the peer. The peer here has no address, so a line for
/// it would wait, and the demo would not end with its input.
#[test]
fn an_unknown_command_is_not_sent_to_the_peer() {
    let (a, _b, _files) = pair_through_files("unknown-command", "127.0.0.1");
    let wait = std::time::Duration::from_secs(10);
    let typed = ["/bridge 2", "/unbridge 2", "/statsu", "/to", "/quit now", "/"];
    let mut demo = Running::start(&["run", a.to_str().unwrap()]);
    for line in typed {
        demo.type_line(line);
        assert!(demo.wait_for("unknown command", wait).is_some(), "{line}: {}", demo.shown());
    }
    drop(demo.child.stdin.take());
    assert!(exited_ok(&mut demo.child, wait), "a line is waiting for the peer: {}", demo.shown());
}

/// `/bind` typed at once after a pair gets its
/// current address, before the demo's first periodic local-change check,
/// is still a local change (spec 04 rule 2): the peer is told, and
/// validates the new address. Before the fix the demo's first report of a
/// local address was the one after the move, which the endpoint takes as a
/// baseline only, so nothing was sent.
///
/// Both endpoints bind an address of this machine that a hint may carry
/// (a loopback address may not stand in a hint, spec 04); the one that
/// moves goes to a second address of this machine, which the other can
/// reach and validate (see [`second_address`]). The test also checks the
/// event fields a harness reads: `hex` on `sent`, `via` and `from` on
/// `delivered`, and the count of validations in `/status`. With no two such
/// addresses it is skipped, and says so.
#[test]
fn bind_at_once_after_a_current_address_tells_the_peer() {
    let Some((ip, moved)) = routable_ipv4().and_then(|ip| Some((ip, second_address(ip)?))) else {
        eprintln!("skipped: this machine has no two IPv4 addresses that reach each other, one of them not loopback");
        return;
    };
    let (ip, moved) = (ip.to_string(), moved.to_string());
    let (a, b, files) = pair_through_files("rebind", &ip);
    let wait = std::time::Duration::from_secs(10);
    // Before either side sends: a parseable hint from `a`'s payload is a
    // candidate at `b`, not yet its current address (review C91, as the review
    // gives it). Empty hints are allowed, and then nothing is asked.
    if std::fs::read(files.join("a.payload")).unwrap().len() > 36 {
        let r = demo_with(&["run", b.to_str().unwrap()], "/status\n/quit\n");
        assert!(
            r.status.success() && text(&r.stdout).lines().any(|s| s.starts_with("peer 1 (") && s.contains("current address none, 1 candidate(s),")),
            "{}",
            text(&r.stdout)
        );
    }

    let mut second = Running::start(&["run", b.to_str().unwrap()]);
    assert!(second.wait_for("event: ready", wait).is_some(), "{}", second.shown());
    let mut first = Running::start(&["run", a.to_str().unwrap()]);
    let bound = first.wait_for("event: bound addr=", wait).unwrap_or_default();
    let port = bound.trim_start_matches("event: bound addr=").split(' ').next().unwrap_or_default().rsplit(':').next().unwrap_or_default().to_string();
    assert!(first.wait_for("event: ready", wait).is_some(), "{}", first.shown());

    // A line makes a handshake; once it is sent the pair has a current
    // address. The move follows at once, well within the 2 seconds before
    // the first periodic check.
    first.type_line("hello");
    let sent = first.wait_for("event: sent peer=1", wait);
    first.type_line(&format!("/bind {moved}"));
    assert_eq!(sent.as_deref(), Some("event: sent peer=1 len=5 hex=68656c6c6f"), "{}", first.shown());
    let delivered = second.wait_for("event: delivered peer=1", wait);
    assert_eq!(
        delivered.as_deref(),
        Some(format!("event: delivered peer=1 len=5 hex=68656c6c6f via=udp from={ip}:{port}").as_str()),
        "{}",
        second.shown()
    );
    let rebound = first.wait_for("event: rebound", wait);
    assert_eq!(rebound, Some(format!("event: rebound addr={moved}:{port}")), "{}", first.shown());

    // The peer is told, and validates the new address.
    let short = std::time::Duration::from_secs(5);
    let validated = second.wait_for(&format!("event: validated peer=1 addr={moved}:{port}"), short);
    if validated.is_none() {
        // Either the peer was not told, or this machine carries no packet
        // between the two addresses for the demo (a firewall may block
        // what is not loopback). A line from the new address tells which:
        // it arrives in the first case only.
        first.type_line("after");
        let control = second.wait_for("event: delivered peer=1 len=5 hex=6166746572", short);
        if control.is_none() {
            eprintln!("skipped: no packet from {moved} reached the peer at {ip} (a firewall?)\n{}", second.shown());
            drop((first, second));
            for dir in [a, b, files] {
                let _ = std::fs::remove_dir_all(dir);
            }
            return;
        }
        panic!("the peer was not told of the move:\n{}\n--- the one that moved:\n{}", second.shown(), first.shown());
    }
    second.type_line("/status");
    let counted = second.wait_for("    validations succeeded ", wait).unwrap_or_default();
    let count: u64 = counted.trim().trim_start_matches("validations succeeded ").parse().unwrap_or(0);
    assert!(count >= 1, "{}", second.shown());

    first.type_line("/quit");
    second.type_line("/quit");
    drop((first, second));
    for dir in [a, b, files] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn the_demo_pairs_v2_pq_by_default() {
    let wait = std::time::Duration::from_secs(10);
    let a = directory("v2-pq-a");
    let b = directory("v2-pq-b");
    let mut offerer = Running::start(&["pair", a.to_str().unwrap(), "--bind", "127.0.0.1"]);
    let mut responder = Running::start(&["pair", b.to_str().unwrap(), "--bind", "127.0.0.1"]);

    let offer_line = offerer.wait_for("payload: ", wait).unwrap_or_else(|| panic!("{}", offerer.shown()));
    let offer_text = offer_line["payload: ".len()..].to_string();
    assert!(offer_text.len() > 2000, "expected v2 PQ Offer text, got {} chars", offer_text.len());

    responder.type_line(&offer_text);
    let answer_line = responder.wait_for("answer: ", wait).unwrap_or_else(|| panic!("{}", responder.shown()));
    let answer_text = answer_line["answer: ".len()..].to_string();
    assert!(responder.wait_for("event: paired peer=1 side=hi version=2", wait).is_some(), "{}", responder.shown());
    assert!(exited_ok(&mut responder.child, wait), "{}", responder.shown());

    offerer.type_line(&answer_text);
    assert!(offerer.wait_for("event: paired peer=1 side=lo version=2", wait).is_some(), "{}", offerer.shown());
    assert!(exited_ok(&mut offerer.child, wait), "{}", offerer.shown());

    drop((offerer, responder));
    for dir in [a, b] {
        let _ = std::fs::remove_dir_all(dir);
    }
}
