//! `mdp-demo`: the four milestones of the thesis, for people at machines.
//!
//! ```text
//! mdp-demo pair <dir> [--bind <ip>] [--port <n>] [--no-keep-port] [--hold]
//!                     [--payload-out <file>] [--payload-in <file>] [--events json]
//! mdp-demo run  <dir> [--bind <ip>] [--port <n>] [--no-keep-port] [--no-last-address]
//!                     [--hold] [--events json] [--initiation-timeout <ms>] [--gate-wait <ms>]
//! ```
//!
//! Milestones 2 to 4 need a third endpoint: run one with `--hold` (at
//! `pair` too, so that its peers learn it will relay and hold), pair it
//! with both others, and on each of those type `/holder <its peer number>`
//! to register the pair with it. It answers Seeks, relays, and holds
//! datagrams for an absent peer (spec 05). The same third endpoint
//! introduces two of its peers with `/introduce <a> <b>` (spec 07).
//!
//! # Events
//!
//! Besides its sentences, the demo prints one line per event, for a
//! harness: `event: <name> key=value ...`, or with `--events json` one
//! JSON object per line, `{"t":<seconds>,"ev":"<name>",...}`. Names:
//! `bound`, `payload`, `paired`, `ready`, `sent` (with the line's bytes as
//! `hex`), `not_sent`, `handshake_started`, `session`, `session_ended`,
//! `validated`, `delivered` (data from a peer, with `hex`; then `via=udp
//! from=<ip:port>`, the source of the UDP packet that carried it, which is
//! the peer's or a holder's: the endpoint does not say which; or
//! `via=file`), `stopped`, `holder`, `file_written`, `file_read` (`opened`
//! or `nothing`), `file_refused`, `intro_offered`, `intro_code`,
//! `intro_ended`, `intro_installed`, `rebound`, `echo`, `error`.
//!
//! `/status` gives each peer a line `validations succeeded <n>`: the
//! [`Event::Validated`] events for it in this run.
//!
//! # Commands
//!
//! `/to <n>` selects a peer; `/status` (ends with `end status`);
//! `/check`; `/bind <ip>` moves to another local address, same port,
//! without a restart (a local change, spec 04 rule 2); `/echo <token>`;
//! `/holder <h> [<n>]` registers the pair with peer `n` (the selected one
//! by default) with holder `h`; `/file-out <path> <text>` writes the text
//! as one sealed datagram for the selected peer to a new file;
//! `/ack-file <path>` writes an owed acknowledgement; `/file-in <path>`
//! reads one; `/introduce <a> <b>`; `/accept <handle>`, `/refuse
//! <handle>`; `/confirm <handle> <new peer number>`, `/reject <handle>`;
//! `/quit`.
//!
//! `pair` prints this endpoint's pairing payload as text, reads the peer's
//! from standard input and stores the new pair in `<dir>`. Run it on both
//! machines and carry each payload to the other machine yourself, over a
//! channel only the two of you control: spec 01 says why a chat message
//! will not do. `run` then loads the pairs, sends each line typed as one
//! datagram to the peer, and prints what arrives.
//!
//! The peer's text is taken exactly as given (spec 01, "Encodings"): a
//! space, tab or line break anywhere in it, padding `=` or any character
//! outside the base64url alphabet is rejected, nothing is stored, and the
//! pairing stays open for another try. Only the line break that ends a
//! typed line is not part of the text. A line longer than any text can be
//! is rejected once 137 bytes of it have come, and the rest of it, up to
//! its line break, is part of the same rejected line.
//!
//! A payload file is not text. `--payload-out` writes the payload bytes
//! and nothing else, and `--payload-in` takes the whole content of the
//! file as the peer's payload bytes (spec 01, "Encodings": "File or
//! cable: the payload bytes and nothing else"; spec 06, "A pairing payload
//! on a file": "the payload is the whole content of the file. It ends
//! where the file ends."). A file with a byte added, a line break
//! included, one that holds the text form, or an empty one, is rejected
//! and the pairing stays open for typed text. The file is read as soon as
//! it is there, so give `--payload-in` a completed file made for this
//! ceremony, or publish it by renaming it, once closed, to an input path
//! that did not exist before; do not copy into a path being polled.
//! `--payload-out` writes a
//! new temporary file in the same directory and renames it, so that a
//! reader never sees part of the payload; the payload file replaces
//! whatever has its name, so it may not be in `<dir>`, where it could
//! replace a stored pair's state, nor anywhere under `<dir>`, which is the
//! endpoint's own storage and keeps nothing of a ceremony but the pair.
//! Nor may it be the `--payload-in` file, by any path the demo can tell
//! leads there (spec 06, rule 8: the endpoint does not rewrite a file it was
//! given); a `--payload-in` file that is there but cannot be read ends the
//! pairing. Nor may `--payload-in` be in or under `<dir>`, or be one of its
//! files by another name: the endpoint writes there. Nor may either option
//! name, by any name of `<dir>`, an entry that opening the store removes
//! (its temporary files, a last address with no pair): that is asked before
//! the store is opened. These are refused before anything is bound or a
//! payload published. Where the demo cannot show a path to be outside
//! `<dir>` (a directory under `<dir>` it cannot list, a `lock` file it cannot
//! probe), it refuses the path too.
//!
//! Payload files go on this machine's own storage, or on storage carried by
//! hand, never on a network share or a file system mounted from the
//! network: a payload must not be sent over a network (spec 01, "The
//! channel"). The demo refuses one where it can tell, and asks again at
//! every read of `--payload-in` and at the write of `--payload-out`, on the
//! path as it is then opened: on Windows a path that names a share
//! (`\\server\share\...`, this machine's own `\\localhost\D$\...` too) or
//! resolves to one (a link, a mapped drive); on Linux a path on a mount whose
//! file system `/proc/self/mountinfo` names as a network one (NFS, SMB/CIFS,
//! 9p, AFS, Ceph, GlusterFS, Lustre, sshfs, davfs, and a FUSE mount whose
//! source is a URL or `host:path`), and any path where that table cannot be
//! read. What it cannot tell is the operator's to avoid: on other Unix
//! systems any network mount; anywhere, a network file system the system
//! shows as a local one (a FUSE mount with a local-looking source, a
//! network block device), a removable drive later carried over a network,
//! or a file that came over a network before it was given.
//!
//! `--bind` is the local address to bind, and should be the address the
//! peer reaches this machine at: it becomes this endpoint's hint, and
//! without a hint from at least one side neither can send first. It is
//! remembered in `<dir>`, so it is needed only the first time; with none
//! given and none remembered the demo does not start. There is no default
//! address, because the only one there could be is the wildcard address,
//! and a socket bound to that lets the system choose the source address
//! of each packet: on a host with several addresses of one family a reply
//! can leave from another address than the one the peer's packet arrived
//! at, which spec 06, UDP rule 4, forbids. For the same reason a wildcard
//! address (`0.0.0.0` or `::`) is refused when it is named.
//!
//! # Broadcast addresses
//!
//! Spec 04 makes unusable "an address the endpoint's own system identifies
//! as a broadcast address". The demo asks its system for none: the
//! standard library has no way to list the networks of the interfaces. So
//! the limited broadcast address is refused, and the broadcast address of
//! a local network is not: a peer's hint that names one is kept as a
//! candidate and offered up to three message 1 packets. The socket never
//! has broadcast sending enabled, so the system itself refuses to send to
//! a broadcast address of a network this host is on; a directed broadcast
//! address of another network is not refused here. An endpoint that can
//! list its interfaces gives each broadcast address to
//! [`LocalNetwork::add_broadcast`].
//!
//! The port is the one given with `--port`, or the one the endpoint had
//! last time, or one the system chooses; it is remembered in `<dir>`
//! unless `--no-keep-port` is given. No port is built in.
//!
//! # What the local-change check does and does not catch
//!
//! Every two seconds, and on `/check`, the demo asks the system which
//! local address a packet to each peer's current address would leave
//! from, and reports it to the endpoint; a change makes the endpoint tell
//! that peer (spec 04, rule 2). The socket is bound to one address and
//! cannot leave it, so this reports the same address every time: to move
//! to a new network, start the demo again with `--bind` and the new
//! address, and the peer learns of it when this endpoint next sends (rule
//! 1 runs there). A change behind a NAT is not reported by any system
//! either. Pairs with no current address are not checked, and need not
//! be: rule 2 has nothing to tell them.
//!
//! # Suspension
//!
//! The timer the endpoint is given is the standard library's monotonic
//! clock. Where it stops while the machine sleeps, the wall clock running
//! ahead of it by more than five seconds is reported as a resume of a
//! timer that did not count the suspension ([`Endpoint::resumed`]): every
//! session and validation attempt is discarded, as spec 02 requires.
//!
//! Where it keeps counting, the endpoint should be told of each suspension
//! ([`Endpoint::suspended`]), so that a challenge whose time passed during
//! it is not sent on resume (spec 04, "Running an attempt"). The standard
//! library has no report of sleep and resume, and a gap in the loop's
//! timing does not tell a sleep from a stalled process, so the demo tells
//! the endpoint nothing: after a sleep it may send one challenge whose
//! time passed during it. An endpoint built on a platform's power
//! notifications calls [`Endpoint::suspended`] before anything else on
//! resume.
//!
//! # Lines typed
//!
//! A line is application data for the selected peer. The protocol queues
//! nothing, so the demo, as an application, keeps a line until the
//! endpoint takes it. `/to <n>` selects a peer, `/status` prints what the
//! endpoint holds, `/check` runs the local-change check now, `/quit` ends.
//! A line that starts with `/` and is no command is refused, not sent.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use std::collections::BTreeMap;

use mdp::address::{Address, LocalNetwork, encode_hints};
use mdp::endpoint::{Endpoint, Event, FileRead, KnockPolicy, NotSent, Offer, Options, PeerId};
use mdp::handshake::Config;
use mdp::introduction::{Comparison, EntryHandle, Notice};
use mdp::lan::LanDiscovery;
use mdp::pairing::{
    CAP_ACCEPTS_INBOUND, CAP_WILL_HOLD, CAP_WILL_RELAY, Ceremony, CeremonyOutcome, Error as PairingError,
    MAX_PAYLOAD_V2, MAX_TEXT_LEN_V2, Reject,
};
use mdp::portmap::{self, MapConfig, PortMapping};
use mdp::rendezvous::Services;
use mdp::store::FileStore;
use mdp::udp::{Received, UdpBearer, UdpPool, discover_local_ipv6};

const BIND_FILE: &str = "bind";
const PORT_FILE: &str = "port";
/// How long an initiation stays pending, and the first wait of the start
/// gate after one fails. Local choices within spec 02's limits.
const INITIATION_TIMEOUT: Duration = Duration::from_secs(30);
const FIRST_GATE_WAIT: Duration = Duration::from_secs(60);
const LOCAL_CHECK_EVERY: Duration = Duration::from_secs(2);
const LAN_PROBE_EVERY: Duration = Duration::from_secs(5);
const LONGEST_SLEEP: Duration = Duration::from_millis(100);
/// How far the wall clock may run ahead of the monotonic timer between two
/// rounds before the demo concludes the machine was suspended and the
/// timer did not count it.
const SUSPENSION: Duration = Duration::from_secs(5);
/// Lines kept for a peer that cannot be sent to yet.
const WAITING_LINES: usize = 100;

struct Arguments {
    command: String,
    dir: PathBuf,
    bind: Option<IpAddr>,
    bind6: Option<std::net::Ipv6Addr>,
    advertise: Option<String>,
    portmap: bool,
    gateway: Option<IpAddr>,
    knock: bool,
    lan: bool,
    auto_nat: bool,
    port: Option<u16>,
    keep_port: bool,
    last_address: bool,
    hold: bool,
    allow_v1: bool,
    allow_v1_intro: bool,
    json: bool,
    payload_out: Option<PathBuf>,
    payload_in: Option<PathBuf>,
    initiation_timeout: Duration,
    gate_wait: Duration,
}

fn usage() -> String {
    "usage:\n  mdp-demo pair <dir> [--bind <ip>] [--bind6 <ipv6>] [--port <n>] [--no-keep-port] [--hold] [--allow-v1] [--portmap] [--gateway <ip>] [--advertise <ip[:port]>] [--auto-nat] [--payload-out <file>] [--payload-in <file>] [--events json]\n  mdp-demo run  <dir> [--bind <ip>] [--bind6 <ipv6>] [--port <n>] [--no-keep-port] [--no-last-address] [--hold] [--allow-v1-intro] [--portmap] [--gateway <ip>] [--advertise <ip[:port]>] [--knock] [--lan] [--auto-nat] [--events json] [--initiation-timeout <ms>] [--gate-wait <ms>]".to_string()
}

/// Prints events for a harness: `event: <name> k=v ...`, or JSON.
struct Out {
    json: bool,
    start: Instant,
}

impl Out {
    fn event(&self, name: &str, fields: &[(&str, String)]) {
        println!("{}", self.line(name, fields));
    }

    /// The line [`Self::event`] prints, without its line break.
    fn line(&self, name: &str, fields: &[(&str, String)]) -> String {
        if self.json {
            let mut line = format!("{{\"t\":{:.3},\"ev\":\"{name}\"", self.start.elapsed().as_secs_f64());
            for (key, value) in fields {
                let value: String = value.chars().flat_map(|c| match c {
                    '"' | '\\' => vec!['\\', c],
                    c if breaks_a_line(c) => format!("\\u{:04x}", c as u32).chars().collect(),
                    c => vec![c],
                }).collect();
                line.push_str(&format!(",\"{key}\":\"{value}\""));
            }
            line.push('}');
            line
        } else {
            let mut line = format!("event: {name}");
            for (key, value) in fields {
                line.push_str(&format!(" {key}={}", printable(value.as_bytes()).replace(' ', "_")));
            }
            line
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn arguments() -> Result<Arguments, String> {
    // As the system gives them: a path (the directory, a payload file) is
    // taken as it is, and an argument that must be text and is not Unicode
    // is refused, where `std::env::args` would panic (review C23).
    let mut args = std::env::args_os().skip(1);
    let word = |arg: std::ffi::OsString| arg.into_string().map_err(|arg| format!("not Unicode: {}\n{}", shown(&arg), usage()));
    let command = word(args.next().ok_or_else(usage)?)?;
    let dir = PathBuf::from(args.next().ok_or_else(usage)?);
    let mut parsed = Arguments {
        command,
        dir,
        bind: None,
        bind6: None,
        advertise: None,
        portmap: false,
        gateway: None,
        knock: false,
        lan: false,
        auto_nat: false,
        port: None,
        keep_port: true,
        last_address: true,
        hold: false,
        allow_v1: false,
        allow_v1_intro: false,
        json: false,
        payload_out: None,
        payload_in: None,
        initiation_timeout: INITIATION_TIMEOUT,
        gate_wait: FIRST_GATE_WAIT,
    };
    let millis = |value: Option<String>, flag: &str| -> Result<Duration, String> {
        let value = value.ok_or(format!("{flag} needs a number of milliseconds"))?;
        value.parse::<u64>().map(Duration::from_millis).map_err(|_| format!("not a number of milliseconds: {}", shown(&value)))
    };
    while let Some(flag) = args.next() {
        let flag = word(flag)?;
        match flag.as_str() {
            "--bind" => {
                let value = word(args.next().ok_or("--bind needs an address")?)?;
                parsed.bind = Some(value.parse().map_err(|_| format!("not an IP address: {}", shown(&value)))?);
            }
            "--bind6" => {
                let value = word(args.next().ok_or("--bind6 needs an IPv6 address")?)?;
                parsed.bind6 = Some(value.parse().map_err(|_| format!("not an IPv6 address: {}", shown(&value)))?);
            }
            "--advertise" => {
                parsed.advertise = Some(word(args.next().ok_or("--advertise needs <ip[:port]>")?)?);
            }
            "--portmap" => parsed.portmap = true,
            "--gateway" => {
                let value = word(args.next().ok_or("--gateway needs an IP address")?)?;
                parsed.gateway = Some(value.parse().map_err(|_| format!("not an IP address: {}", shown(&value)))?);
            }
            "--knock" => parsed.knock = true,
            "--lan" => parsed.lan = true,
            "--auto-nat" => {
                parsed.auto_nat = true;
                parsed.portmap = true;
                parsed.knock = true;
                parsed.lan = true;
            }
            "--port" => {
                let value = word(args.next().ok_or("--port needs a number")?)?;
                parsed.port = Some(value.parse().map_err(|_| format!("not a port: {}", shown(&value)))?);
            }
            "--no-keep-port" => parsed.keep_port = false,
            "--no-last-address" => parsed.last_address = false,
            "--hold" => parsed.hold = true,
            "--allow-v1" => parsed.allow_v1 = true,
            "--allow-v1-intro" => parsed.allow_v1_intro = true,
            "--events" => match args.next().map(word).transpose()?.as_deref() {
                Some("json") => parsed.json = true,
                Some("text") => parsed.json = false,
                _ => return Err("--events takes json or text".to_string()),
            },
            "--payload-out" => parsed.payload_out = Some(PathBuf::from(args.next().ok_or("--payload-out needs a file")?)),
            "--payload-in" => parsed.payload_in = Some(PathBuf::from(args.next().ok_or("--payload-in needs a file")?)),
            // For tests: shorter time limits, within spec 02's. The spec's
            // defaults are not changed; these are the demo's local choices.
            "--initiation-timeout" => parsed.initiation_timeout = millis(args.next().map(word).transpose()?, "--initiation-timeout")?,
            "--gate-wait" => parsed.gate_wait = millis(args.next().map(word).transpose()?, "--gate-wait")?,
            other => return Err(format!("unknown option {}\n{}", shown(other), usage())),
        }
    }
    Ok(parsed)
}

/// The text of a small file the demo writes (`bind`, `port`), trimmed. No
/// more than 129 bytes are read; a longer file is not one of them.
fn read_trimmed(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut text = String::new();
    fs::File::open(path).ok()?.take(129).read_to_string(&mut text).ok()?;
    (text.len() <= 128).then(|| text.trim().to_owned())
}

/// Binds the socket by spec 06, UDP rule 3, and remembers the address and,
/// unless told not to, the port.
fn bind(arguments: &Arguments, out: &Out) -> Result<UdpBearer, String> {
    let dir = &arguments.dir;
    let remembered = read_trimmed(&dir.join(BIND_FILE)).and_then(|text| text.parse::<IpAddr>().ok());
    // No default: the only address there could be is the wildcard, which
    // does not keep spec 06, UDP rule 4, on a host with several addresses.
    let local = arguments.bind.or(remembered).ok_or(
        "no address to bind: give --bind <ip>, the address the peer reaches this machine at (it is remembered afterwards)",
    )?;
    if local.is_unspecified() {
        return Err(format!(
            "{local} is a wildcard address: from it the system chooses the source of each packet, and a reply can leave from the wrong address (spec 06, UDP rule 4). Give --bind the address the peer reaches this machine at"
        ));
    }
    let kept = if arguments.keep_port { read_trimmed(&dir.join(PORT_FILE)).and_then(|text| text.parse().ok()) } else { None };
    let bearer = UdpBearer::bind(local, arguments.port, kept).map_err(|e| format!("cannot bind {local}: {e}"))?;
    let bound = bearer.local().map_err(|e| e.to_string())?;
    fs::write(dir.join(BIND_FILE), local.to_string()).map_err(|e| e.to_string())?;
    if arguments.keep_port {
        fs::write(dir.join(PORT_FILE), bound.port().to_string()).map_err(|e| e.to_string())?;
        if kept.is_some_and(|port| port != bound.port()) && arguments.port.is_none() {
            println!("note: the port kept from last time was not free; hints and stored addresses that name it no longer reach this endpoint");
        }
    } else {
        let _ = fs::remove_file(dir.join(PORT_FILE));
    }
    println!("bound {bound}");
    out.event("bound", &[("addr", bound.to_string()), ("kept_port", kept.is_some_and(|p| p == bound.port()).to_string())]);
    Ok(bearer)
}

fn parse_advertised(spec: &str, default_port: u16) -> Result<Address, String> {
    if let Ok(sock) = spec.parse::<std::net::SocketAddr>() {
        return Ok(Address::from_socket(sock));
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(Address::from_socket(std::net::SocketAddr::new(ip, default_port)));
    }
    Err(format!("not an IP or IP:port: {}", shown(spec)))
}

fn setup_pool(arguments: &Arguments, primary: UdpBearer, out: &Out) -> Result<(UdpPool, Option<PortMapping>), String> {
    let bound = primary.local().map_err(|e| e.to_string())?;
    let mut pool = match bound.ip() {
        IpAddr::V4(_) => UdpPool::from_v4(primary),
        IpAddr::V6(_) => UdpPool::from_v6(primary),
    };
    // Optional second IPv6 socket when explicitly requested or auto-discovered.
    let v6_ip = arguments.bind6.or_else(|| {
        if arguments.auto_nat && pool.v6().is_none() {
            discover_local_ipv6()
        } else {
            None
        }
    });
    if let Some(ip6) = v6_ip
        && pool.v6().is_none()
    {
        match UdpBearer::bind(IpAddr::V6(ip6), arguments.port, None) {
            Ok(b6) => {
                if let Ok(addr6) = b6.local() {
                    println!("bound6 {addr6}");
                    out.event("bound6", &[("addr", addr6.to_string())]);
                }
                pool.set_v6(Some(b6));
            }
            Err(e) if arguments.bind6.is_some() => {
                return Err(format!("cannot bind IPv6 {ip6}: {e}"));
            }
            Err(_) => {}
        }
    }
    let mut advertised = Vec::new();
    if let Some(spec) = &arguments.advertise {
        advertised.push(parse_advertised(spec, bound.port())?);
    }
    let mapping = if arguments.portmap {
        let mut cfg = MapConfig::new(bound.ip(), bound.port());
        cfg.gateway = arguments.gateway;
        match portmap::map_udp(&cfg) {
            Ok(pm) => {
                let ext = pm.external_addr();
                let proto = pm.protocol().to_string();
                let hops = pm.hops().len();
                let public = pm.is_public();
                println!("portmap: {ext} via {proto} ({hops} hop(s), public={public})");
                out.event(
                    "portmap",
                    &[
                        ("addr", ext.to_string()),
                        ("proto", proto),
                        ("hops", hops.to_string()),
                        ("public", public.to_string()),
                    ],
                );
                if !advertised.contains(&ext) {
                    advertised.insert(0, ext);
                }
                Some(pm)
            }
            Err(e) => {
                println!("note: portmap failed: {e}");
                out.event("portmap_failed", &[("reason", e.to_string())]);
                None
            }
        }
    } else {
        None
    };
    if !advertised.is_empty() {
        pool.set_advertised(advertised);
    }
    Ok((pool, mapping))
}

fn options(arguments: &Arguments, pool: &UdpPool) -> Result<Options, String> {
    Ok(Options {
        handshake: Config::new(arguments.initiation_timeout, arguments.gate_wait)
            .ok_or("bad time limits: the timeout must be 1 ms to 1 hour and the gate wait at least the timeout and 10 ms")?,
        persist_last_address: arguments.last_address,
        // Introductions are not kept across a restart of the demo.
        persist_introductions: false,
        // A holder serves everything spec 05 defines; held items are not
        // kept across a restart.
        services: if arguments.hold { Services::all() } else { Services::default() },
        local: LocalNetwork::new(),
        bearers: pool.bearers().map_err(|e| e.to_string())?,
    })
}

/// The monotonic timer the endpoint is given readings of. The origin is a
/// day before the start, so that no reading is near zero.
struct Timer(Instant);

impl Timer {
    fn now(&self) -> Duration {
        Duration::from_secs(86_400) + self.0.elapsed()
    }
}

fn pair(arguments: &Arguments) -> Result<(), String> {
    let out = Out { json: arguments.json, start: Instant::now() };
    let payload_files = [("--payload-out", &arguments.payload_out), ("--payload-in", &arguments.payload_in)];
    // Spec 01, "The channel": "A payload generated by this in-person
    // ceremony MUST NOT be sent on a network bearer". A payload file on a
    // network share or mount is sent to its server when it is written, and
    // one read from there came over the network (spec 06: "A file that
    // arrived by a network is not one"). So a payload file on a network, or
    // one the demo cannot show is not, is refused first, before the store is
    // opened, anything is bound or any file is written or read (review C92,
    // C101). [`not_on_a_network`] is the one rule: asked here, and again
    // before every read of `--payload-in` ([`try_read_payload_file`]: the
    // read before publishing and each read while the file is waited for) and
    // before `--payload-out` is written ([`write_payload_file`]), each time
    // on the path as it is then opened, so that a file that appears later,
    // or a link that leads to a network later, is not read or written either
    // (review C98). See [`on_a_network`] for what it tells and what it cannot.
    for (flag, path) in payload_files {
        if let Some(path) = path {
            not_on_a_network(path, flag == "--payload-out").map_err(|e| format!("{flag} {}: {e}\n{}", shown(path), usage()))?;
        }
    }
    // Opening the store removes what the store left in its directory (its
    // temporary files, a last address with no pair) and creates its `lock`.
    // A name given as either option may not be one of those, by any name of
    // the directory (spec 06, rule 8: "The endpoint does not delete, rename,
    // move, mark or rewrite a file it was given"; review C93, C99). So where
    // the directory is there, each option is asked by [`in_storage`] before
    // the store is opened, both as the directory entry its name is (its
    // directory resolved, its own name not followed: the entry the store
    // would remove, a link at that name among them) and as what it leads
    // to ([`in_storage_by_name`]); and again below with the store open. What
    // cannot be resolved for a reason other than not being there is refused
    // (review C100).
    match fs::canonicalize(&arguments.dir) {
        Ok(dir) => {
            for (flag, path) in payload_files {
                if let Some(path) = path
                    && let Some(found) = in_storage_by_name(path, &dir)
                {
                    return Err(found.refusal(flag, path));
                }
            }
        }
        // Nothing is there for the store to remove.
        Err(error) if absent(&error) => {}
        Err(error) => return Err(format!("cannot open {}: {error}", shown(&arguments.dir))),
    }
    let store = FileStore::open(&arguments.dir).map_err(|e| format!("cannot open {}: {e}", shown(&arguments.dir)))?;
    // The `--payload-in` file again, with the store open (review C93): not
    // in or under the endpoint's directory ([`in_storage`], whose lock probe
    // now sees the store's own `lock`), and not, by another name, a file at
    // the top of it: `bind` below writes `bind` and `port` in place, or
    // removes `port`, and a hard link to one of them is that file. Told by
    // [`is_same`] (device and inode on Unix) and by the lock probe
    // ([`one_file_by_lock`], which tells a hard link on Windows too). A
    // probe that cannot answer refuses (review C100).
    if let Some(path) = &arguments.payload_in {
        if let Some(found) = in_storage_by_name(path, store.dir()) {
            return Err(found.refusal("--payload-in", path));
        }
        match resolved(path) {
            Ok(input) => {
                for entry in fs::read_dir(store.dir()).map_err(|e| format!("cannot open {}: {e}", shown(&arguments.dir)))? {
                    let stored = entry.map_err(|e| format!("cannot open {}: {e}", shown(&arguments.dir)))?.path();
                    if is_same(&input, &stored) || one_file_by_lock(path, &stored).map_err(|e| Storage::Unverified(e).refusal("--payload-in", path))? {
                        return Err(Storage::Own.refusal("--payload-in", path));
                    }
                }
            }
            Err(error) if absent(&error) => {}
            Err(error) => return Err(Storage::Unverified(error).refusal("--payload-in", path)),
        }
    }
    // The payload file replaces whatever has its name. In the endpoint's own
    // directory that could be a stored pair's state, so it is refused there
    // before anything is written, as `/file-out` never replaces a file. Nor
    // may it go anywhere under that directory: what is there is the
    // endpoint's persistent storage, which keeps nothing of a ceremony but
    // the pair record (spec 01, "Pair record"; review C36). The payload
    // file's directory is resolved, and it and each directory above it are
    // compared with the endpoint's by [`is_same`], so a sibling whose name
    // merely begins with the directory's is not under it, and on Unix an
    // alias of the directory that resolves to another path (a bind mount,
    // a spelling a case-folding volume resolves to itself) is (review C86).
    // And each of them, and the directory as given, is asked by the lock
    // probe ([`locked_elsewhere`]) whether its `lock` file is the one this
    // store holds, open since `FileStore::open` above and locked through
    // another name: a lock belongs to the file, not to the name, so this
    // tells the directory by any path, on Windows too, where [`is_same`]
    // cannot (a path through this machine's own administrative share,
    // `\\localhost\D$\...`; round 43, now refused above as a share). A
    // directory whose `lock` another open file holds is refused too, and
    // the refusal says only that (review C94): it is this endpoint's
    // directory by a name the other tests do not tell, or another open
    // endpoint's storage, whose files a payload file could replace as well,
    // or a `lock` file another program holds, which is a refusal too many.
    // On Unix the directories under the endpoint's are compared too, so a
    // mount of one of them alone is told (review C95; see [`in_storage`]), and
    // a directory there that cannot be listed refuses (review C100).
    if let Some(path) = &arguments.payload_out {
        // The file itself is not followed: the payload file replaces a link
        // at its name, not what the link leads to.
        let named = entry(path).map_err(|e| format!("cannot write {}: {e}", shown(path)))?;
        if let Some(found) = in_storage(path, &named, store.dir()) {
            return Err(found.refusal("--payload-out", path));
        }
        // Nor is a file given as `--payload-in` written over: "The endpoint
        // does not delete, rename, move, mark or rewrite a file it was
        // given" (spec 06, rule 8). Where the two options name one file, by
        // whatever path, the pairing is refused before anything is bound or
        // written. Where both files are there, the lock probe
        // ([`one_file_by_lock`]) is asked as well as [`is_same`]: it tells
        // one file by any two names, a hard link on Windows among them
        // (round 43; a share path is refused above, round 44).
        if let Some(given) = &arguments.payload_in {
            let output = resolved(path).map_err(|e| format!("cannot write {}: {e}", shown(path)))?;
            let input = match resolved(given) {
                Ok(input) => Some(input),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("cannot read {}: {e}\n{}", shown(given), usage())),
            };
            // A probe that cannot answer refuses (review C100).
            let unanswered = |e: io::Error| format!("--payload-out {} cannot be told apart from the --payload-in file: {e}; give two separate files\n{}", shown(path), usage());
            if input.is_some_and(|input| is_same(&output, &input)) || one_file_by_lock(given, path).map_err(unanswered)? {
                return Err(format!("--payload-out {} is the --payload-in file; give two separate files\n{}", shown(path), usage()));
            }
        }
    }
    // A `--payload-in` file that is already there is read now, before this
    // side's payload is published or anything is bound, so that publishing
    // cannot replace a peer's payload not yet read where the guard above
    // cannot tell that the two options name one file (review C76). If it is
    // there but cannot be read, or is not a regular file, the pairing ends
    // here: a peer's payload that exists is never written over unread
    // (review C87).
    let taken = match &arguments.payload_in {
        Some(path) => try_read_payload_file(path).map_err(|e| format!("cannot read {}: {e}\n{}", shown(path), usage()))?,
        None => None,
    };
    let bearer = bind(arguments, &out)?;
    let (pool, mut mapping) = setup_pool(arguments, bearer, &out)?;
    // Until the pair is stored, a line that cannot be written (its reader
    // gone) ends the pairing with an error and nothing stored, where
    // `println!` would panic.
    let say = |line: &str| writeln!(io::stdout().lock(), "{line}").map_err(|e| e.to_string());
    let timer = Timer(Instant::now());
    let hints = encode_hints(&pool.hints().map_err(|e| e.to_string())?, &LocalNetwork::new());
    if hints.is_empty() {
        say("note: this payload carries no address hint, so the peer cannot send first; this side must.")?;
        say("      bind an address the peer can reach with --bind to give it one.")?;
    }
    let next = match store.peers().map_err(|e| e.to_string())?.last() {
        None => 1,
        Some(peer) => peer.0.checked_add(1).ok_or("no higher peer handle available")?,
    };
    let (mut endpoint, refused) =
        Endpoint::start(store, options(arguments, &pool)?, timer.now()).map_err(|e| e.to_string())?;
    if arguments.allow_v1_intro {
        endpoint.set_allow_legacy_v1_introductions(true);
    }
    for peer in refused {
        say(&format!("warning: the stored state of peer {peer} is damaged; it was not started"))?;
    }
    let mut caps = if arguments.hold { CAP_WILL_RELAY | CAP_WILL_HOLD } else { 0 };
    if arguments.advertise.is_some() || mapping.as_ref().is_some_and(PortMapping::is_public) {
        caps |= CAP_ACCEPTS_INBOUND;
    }
    let mut ceremony = if arguments.allow_v1 {
        Ceremony::start_v1(caps, &hints).map_err(|e| e.to_string())?
    } else {
        Ceremony::start(caps, &hints).map_err(|e| e.to_string())?
    };
    let text = ceremony.payload_text().ok_or("the ceremony has ended")?;
    if arguments.allow_v1 {
        say("This endpoint's pairing payload. Give it to the peer over a channel only the two of you control:")?;
    } else {
        say("This endpoint's post-quantum v2 pairing Offer. Give it to the peer over a channel only the two of you control:")?;
    }
    say(&text)?;
    say(&format!("payload: {text}"))?;
    say(&out.line("payload", &[("text", text.clone())]))?;
    if let Some(path) = &arguments.payload_out {
        let payload = ceremony.payload().ok_or("the ceremony has ended")?;
        write_payload_file(path, payload).map_err(|e| format!("cannot write {}: {e}", shown(path)))?;
    }
    let mut complete = |given: Given<'_>, endpoint: &mut Endpoint<FileStore>| -> Result<bool, String> {
        let outcome = if arguments.allow_v1 {
            let res = match given {
                Given::Text(text) => ceremony.complete_text(text),
                Given::File(bytes) => ceremony.complete(bytes),
            };
            res.map(CeremonyOutcome::Paired)
        } else {
            match given {
                Given::Text(text) => ceremony.complete_or_respond_text(text),
                Given::File(bytes) => ceremony.complete_or_respond(bytes),
            }
        };
        match outcome {
            Ok(CeremonyOutcome::Paired(record)) => {
                let peer = PeerId(next);
                let side = record.side();
                let ver = record.version();
                endpoint.add_pair(peer, record, timer.now()).map_err(|e| e.to_string())?;
                let mut stdout = io::stdout().lock();
                if arguments.allow_v1 {
                    let _ = writeln!(stdout, "paired: this is peer {peer} here ({side:?} side). Start `mdp-demo run {}`.", shown(&arguments.dir));
                    let _ = writeln!(stdout, "{}", out.line("paired", &[("peer", peer.to_string()), ("side", format!("{side:?}").to_lowercase())]));
                } else {
                    let _ = writeln!(stdout, "paired: this is peer {peer} here ({side:?} side, v{ver}). Start `mdp-demo run {}`.", shown(&arguments.dir));
                    let _ = writeln!(stdout, "{}", out.line("paired", &[("peer", peer.to_string()), ("side", format!("{side:?}").to_lowercase()), ("version", ver.to_string())]));
                }
                Ok(true)
            }
            Ok(CeremonyOutcome::PairedWithAnswer { record, answer }) => {
                let peer = PeerId(next);
                let side = record.side();
                let ver = record.version();
                let ans_text = answer.text();
                endpoint.add_pair(peer, record, timer.now()).map_err(|e| e.to_string())?;
                let mut stdout = io::stdout().lock();
                let _ = writeln!(stdout, "Give this pairing Answer back to the peer so they can finish pairing:");
                let _ = writeln!(stdout, "{ans_text}");
                let _ = writeln!(stdout, "answer: {ans_text}");
                let _ = writeln!(stdout, "{}", out.line("answer", &[("text", ans_text)]));
                let _ = writeln!(stdout, "paired: this is peer {peer} here ({side:?} side, v{ver}). Start `mdp-demo run {}`.", shown(&arguments.dir));
                let _ = writeln!(stdout, "{}", out.line("paired", &[("peer", peer.to_string()), ("side", format!("{side:?}").to_lowercase()), ("version", ver.to_string())]));
                Ok(true)
            }
            // Spec 01: "A received payload that is rejected is discarded and
            // the ceremony continues". Nothing is stored; another try may
            // follow under the same key.
            Err(error) => {
                let hint = match given {
                    Given::Text(text) => rejection_hint(&error, text),
                    Given::File(bytes) => file_rejection_hint(&error, bytes),
                };
                say(&format!("{error}{hint}. Nothing was stored; this pairing is still open."))?;
                Ok(false)
            }
        }
    };
    if let Some(path) = &arguments.payload_in {
        let content = first_payload(taken, || {
            for _ in 0..600 {
                std::thread::sleep(Duration::from_millis(100));
                match try_read_payload_file(path) {
                    Ok(Some(content)) => return Ok(Some(content)),
                    Err(error) if refused_as_on_a_network(&error) => return Err(error),
                    _ => {}
                }
            }
            Ok(None)
        })
        .map_err(|e| format!("cannot read {}: {e}", shown(path)))?
        .ok_or_else(|| format!("no payload appeared in {}", shown(path)))?;
        if complete(Given::File(&content), &mut endpoint)? {
            if let Some(pm) = &mut mapping {
                pm.unmap();
            }
            return Ok(());
        }
    }
    say("Paste the peer's payload and press Enter:")?;
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut input = io::stdin().lock();
    let mut line = Vec::new();
    let typed_line_read = if arguments.allow_v1 { 137u64 } else { TYPED_LINE_READ };
    loop {
        line.clear();
        // No more of a line is read than `typed_line_read`: a longer line
        // is not held whole, and the ceremony rejects what was read.
        if io::Read::take(&mut input, typed_line_read).read_until(b'\n', &mut line).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let Some(text) = typed_text(&line) else { continue };
        if complete(Given::Text(&text), &mut endpoint)? {
            if let Some(pm) = &mut mapping {
                pm.unmap();
            }
            return Ok(());
        }
        // The rest of a longer line, up to its line break, belongs to the
        // rejected line, and is not another one: a valid text at its end
        // is not taken.
        if line.len() as u64 == typed_line_read && !line.ends_with(b"\n") {
            input.skip_until(b'\n').map_err(|e| e.to_string())?;
        }
        say("Paste the peer's payload again, exactly as it is shown, and press Enter:")?;
        io::stdout().flush().map_err(|e| e.to_string())?;
    }
    if let Some(pm) = &mut mapping {
        pm.unmap();
    }
    Err("no payload was given; nothing was stored".to_string())
}

/// The pairing text in one typed line, as read with its line terminator.
///
/// Spec 01, "Encodings", Text: "A receiver MUST reject the text unless it
/// decodes and re-encoding the decoded bytes reproduces the input exactly.
/// That excludes `=`, whitespace, ...". The line terminator that ends a
/// typed line, `\n` or `\r\n`, is how a line is entered at a terminal and
/// is not part of what was typed: it is removed, once, and nothing else is.
/// A space, a tab, a second `\r` or a lone `\r` at the end of input is
/// part of the text, and spec 01 rejects it. `None` for an empty line
/// (Enter pressed with nothing typed): no text was given, so there is
/// nothing to accept or reject. Bytes that are not UTF-8 become U+FFFD,
/// which is outside the alphabet, so such a line is rejected too.
fn typed_text(line: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    let text = match line.strip_suffix(b"\n") {
        Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
        None => line,
    };
    (!text.is_empty()).then(|| String::from_utf8_lossy(text))
}

/// A peer's payload as `pair` was given it: typed text, or the content of
/// a `--payload-in` file.
#[derive(Clone, Copy)]
enum Given<'a> {
    Text(&'a str),
    File(&'a [u8]),
}

/// The most of a `--payload-in` file that is read: one byte more than the
/// longest v2 pairing payload (`1605 + 64 = 1669` bytes).
const PAYLOAD_FILE_READ: u64 = (MAX_PAYLOAD_V2 + 1) as u64;

/// The most of one typed line that is read: the longest v2 pairing payload's
/// unpadded base64url text (`2226` chars), plus `\r\n`, plus one byte more.
const TYPED_LINE_READ: u64 = (MAX_TEXT_LEN_V2 + 3) as u64;

/// Writes `payload` as the whole content of the file at `path`: the
/// payload bytes and nothing else, with no line ending (spec 01,
/// "Encodings", File or cable; spec 06, "A pairing payload on a file").
///
/// First [`not_on_a_network`] is asked of `path` and of its directory, where
/// the temporary file is made, as they are now: nothing is written on a
/// network, or where the demo cannot show it is not (review C98, C101).
///
/// The bytes go to a temporary file in the same directory, which is then
/// renamed to `path`, so that a reader that polls for the file never sees
/// part of it. The temporary file is created new: a file already at its
/// name is not this call's, and is neither written through nor removed;
/// the write then fails. Once created, the temporary file is removed if
/// anything fails, and an error says so if it cannot be.
fn write_payload_file(path: &Path, payload: &[u8]) -> io::Result<()> {
    not_on_a_network(path, true)?;
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
    let mut temporary_name = name.to_os_string();
    temporary_name.push(format!(".{}.partial", std::process::id()));
    let temporary = path.with_file_name(temporary_name);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
    let written = file.write_all(payload).and_then(|()| file.sync_all());
    drop(file);
    match written.and_then(|()| fs::rename(&temporary, path)) {
        Ok(()) => Ok(()),
        Err(error) => match fs::remove_file(&temporary) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(io::Error::new(error.kind(), format!("{error}; and {} could not be removed: {cleanup}", shown(&temporary)))),
        },
    }
}

/// The peer's payload for `pair`'s `--payload-in` file: the bytes read
/// before this side's payload was published, where there were any, and only
/// where there were none what `later` (the wait for the file) finds, or the
/// error that ended the wait. A completed file read early is not read
/// again, so what is paired with is what the peer wrote, even where the
/// file has changed since (review C97).
fn first_payload<E>(taken: Option<Vec<u8>>, later: impl FnOnce() -> Result<Option<Vec<u8>>, E>) -> Result<Option<Vec<u8>>, E> {
    match taken {
        Some(content) => Ok(Some(content)),
        None => later(),
    }
}

/// Why [`not_on_a_network`] refused a payload file: it is on a network
/// (`None`), or the demo could not show it is not (the error that stopped it).
#[derive(Debug)]
struct OnANetwork(Option<io::Error>);

impl std::fmt::Display for OnANetwork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            None => f.write_str("the file is on a network share or a file system mounted from the network")?,
            Some(error) => write!(f, "the file cannot be shown not to be on a network share or a file system mounted from the network ({error})")?,
        }
        f.write_str(": a pairing payload is not sent over a network (spec 01). Give a file on this machine's own storage, or on storage carried by hand")
    }
}

impl std::error::Error for OnANetwork {}

/// The one rule every read of `pair`'s `--payload-in` and the write of its
/// `--payload-out` passes, on the path as it is about to be opened (review
/// C98): an error unless [`on_a_network`] shows `path`, and for a write
/// (`writing`) also its directory, where the temporary file is made, not to
/// be on a network. An error of [`on_a_network`] is a refusal too: what
/// cannot be shown local is not taken to be (review C100, C101). The error
/// is told by [`refused_as_on_a_network`].
fn not_on_a_network(path: &Path, writing: bool) -> io::Result<()> {
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    for asked in std::iter::once(path).chain(writing.then_some(directory)) {
        match on_a_network(asked) {
            Ok(false) => {}
            Ok(true) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, OnANetwork(None))),
            Err(error) => return Err(io::Error::new(io::ErrorKind::PermissionDenied, OnANetwork(Some(error)))),
        }
    }
    Ok(())
}

/// Whether `error` is a refusal of [`not_on_a_network`].
fn refused_as_on_a_network(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<OnANetwork>())
}

/// Whether the file at `path`, or where it would be, is on a network share
/// or a file system mounted from the network, as far as this system shows
/// it (review C92, C101). The path is resolved first ([`nearest_resolved`]:
/// the path, or the nearest directory above it that is there, with links
/// followed), so a link to a network, or a relative path from a working
/// directory on one, is told.
///
/// On Windows: a path that names a share (`\\server\share\...`,
/// `\\?\UNC\server\share\...`; this machine's own administrative share
/// `\\localhost\D$\...` is one), or that resolves to one (a symbolic link to
/// a share; a drive letter mapped to one resolves to the share's path).
/// On Linux: a path on a mount whose file system the process's mount table
/// (`/proc/self/mountinfo`) names as a network one ([`mounted_from_a_network`],
/// [`network_file_system`]). An error is returned where the path cannot be
/// resolved for a reason other than its not being there, or the table cannot
/// be read or does not read as the kernel writes it: the caller refuses then.
///
/// What it does not show, recorded: on Unix systems other than Linux, any
/// network mount (the standard library has no call that tells the file
/// system a path is on, and `/proc` is not there): the operator's to avoid;
/// on Linux, a network file system the table shows as a local one (a FUSE
/// mount whose source does not look like a host or a URL, a network block
/// device under a local file system); on Windows, a network file system the
/// system presents as a local drive and not as a share; on any system, a
/// removable drive carried over a network afterwards, or a file that came
/// over a network before it was given. And the answer is for the moment it
/// is asked: a mount made or a link changed between it and the open that
/// follows is not seen. Payload files go on this machine's own storage or
/// on storage carried by hand.
fn on_a_network(path: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let names_one = |path: &Path| {
            matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..)))
        };
        Ok(names_one(path) || names_one(&nearest_resolved(path)?))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let found = nearest_resolved(path)?;
        mounted_from_a_network(&fs::read("/proc/self/mountinfo")?, &found)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    {
        // Nothing here tells a network mount; a path that cannot be resolved is still an error.
        nearest_resolved(path).map(|_| false)
    }
}

/// `path` resolved by the system (`fs::canonicalize`) where it is there, else
/// the nearest directory above it that is there, resolved (an empty path is
/// the working directory). Any error but a name not being there is
/// returned, as is a path no part of which is there.
fn nearest_resolved(path: &Path) -> io::Result<PathBuf> {
    for part in path.ancestors() {
        match fs::canonicalize(if part.as_os_str().is_empty() { Path::new(".") } else { part }) {
            Ok(found) => return Ok(found),
            Err(error) if absent(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(io::ErrorKind::NotFound, "no part of the path is there"))
}

/// Whether `error` says that a name is not there: no such file, a name on
/// the way that is not a directory, or a name no file can have here (on
/// Windows, one with a line break in it, say).
fn absent(error: &io::Error) -> bool {
    matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidFilename)
}

/// Whether `path`, absolute and resolved, is on a network file system by the
/// mount table `table`, the text of `/proc/self/mountinfo` (proc(5): one
/// mount per line, the mount point the fifth field, then optional fields
/// up to a lone `-`, then the file system type and the mount's source, with
/// a space, tab, line break or backslash written as `\` and three octal
/// digits). The mount that holds `path` is the one whose mount point is the
/// longest that `path` begins with, whole components compared; of two on
/// the same point the later, which hides the earlier. Its type and source
/// decide ([`network_file_system`]). A line that does not read as such, or
/// a table with no mount that holds `path`, is an error: what cannot be read
/// is not taken to be local.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mounted_from_a_network(table: &[u8], path: &Path) -> io::Result<bool> {
    let unreadable = |what: &str| io::Error::new(io::ErrorKind::InvalidData, format!("/proc/self/mountinfo: {what}"));
    let mut holder: Option<(usize, bool)> = None;
    for line in table.split(|&byte| byte == b'\n').filter(|line| !line.is_empty()) {
        let fields: Vec<&[u8]> = line.split(|&byte| byte == b' ').collect();
        let separator = fields.iter().position(|field| *field == b"-").filter(|&at| at >= 6).ok_or_else(|| unreadable("a line without its fields"))?;
        let (Some(kind), Some(source)) = (fields.get(separator + 1), fields.get(separator + 2)) else {
            return Err(unreadable("a line without its file system type and source"));
        };
        let point = unescaped(fields[4]);
        if point.first() != Some(&b'/') || kind.is_empty() {
            return Err(unreadable("a line without a mount point"));
        }
        let point = path_of(&point);
        if path.starts_with(&point) {
            let depth = point.components().count();
            if holder.is_none_or(|(deepest, _)| depth >= deepest) {
                holder = Some((depth, network_file_system(&unescaped(kind), &unescaped(source))));
            }
        }
    }
    holder.map(|(_, network)| network).ok_or_else(|| unreadable("no mount holds the path"))
}

/// A field of `/proc/self/mountinfo` with its `\` and three octal digits
/// written back as the byte they stand for.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn unescaped(field: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&first, after)) = rest.split_first() {
        let octal = after.get(..3).filter(|digits| digits.iter().all(|digit| (b'0'..=b'7').contains(digit)));
        match octal {
            Some(digits) if first == b'\\' => {
                bytes.push(digits.iter().fold(0u8, |value, digit| value.wrapping_mul(8).wrapping_add(digit - b'0')));
                rest = &after[3..];
            }
            _ => {
                bytes.push(first);
                rest = after;
            }
        }
    }
    bytes
}

/// The path that the bytes of a mount point name.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn path_of(bytes: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

/// Whether a mount of file system type `kind` from `source` carries its
/// files over a network: one of the network file systems (NFS, SMB/CIFS,
/// 9p, AFS, Ceph, GlusterFS, Lustre, sshfs, davfs, NCP, Coda), or a FUSE
/// mount (`fuse`, `fuse.*`) whose source is a URL (`scheme://...`) or a
/// `host:path` (`user@host:/dir`, `remote:`). Recorded: a 9p mount is one
/// even where its server is this machine (Windows' own drives in WSL, a
/// Docker host's directory); a FUSE mount whose source names no host
/// (`gvfsd-fuse`, say) is taken as local.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn network_file_system(kind: &[u8], source: &[u8]) -> bool {
    const NETWORK: [&[u8]; 14] =
        [b"nfs", b"nfs4", b"cifs", b"smb3", b"smbfs", b"9p", b"afs", b"ceph", b"glusterfs", b"lustre", b"fuse.sshfs", b"davfs", b"ncpfs", b"coda"];
    let fuse = kind == b"fuse" || kind.starts_with(b"fuse.");
    let from_a_host = source.windows(3).any(|three| three == b"://")
        || source.iter().position(|&byte| byte == b':').is_some_and(|at| at > 0 && !source[..at].contains(&b'/'));
    NETWORK.contains(&kind) || fuse && from_a_host
}

/// What [`in_storage`] found.
enum Storage {
    /// The endpoint's own directory, or something in or under it.
    Own,
    /// A directory, as given or resolved, whose `lock` file another open
    /// file holds locked.
    Locked(PathBuf),
    /// What could not be told (review C100): a directory under the endpoint's
    /// that could not be listed, a `lock` file that could not be probed, a
    /// path that could not be resolved; the error that stopped it.
    Unverified(io::Error),
}

impl Storage {
    /// The refusal of `pair` for the payload file `path` given as `flag`.
    fn refusal(&self, flag: &str, path: &Path) -> String {
        let what = match self {
            Self::Own => "is in the endpoint's own directory, by one name or another: what is there is the endpoint's storage, which the endpoint writes, and which keeps nothing of a ceremony but the pair".to_string(),
            Self::Locked(dir) => format!(
                "is in {}, whose `lock` file another open file holds locked, as an open endpoint's directory does (this endpoint's by a name not told otherwise, or another endpoint's); or another program holds a file of that name",
                shown(dir)
            ),
            Self::Unverified(error) => format!("could not be verified to be outside endpoint storage ({error})"),
        };
        match flag {
            "--payload-out" => format!("cannot write {}: the payload file {what}", shown(path)),
            _ => format!("cannot use {} as {flag}: the file {what}\n{}", shown(path), usage()),
        }
    }
}

/// The directory entry `path` names: its directory resolved
/// (`fs::canonicalize`), joined to its own name as given, which is not
/// followed (a link at that name is the entry, not what it leads to). A path
/// with no name of its own (`..`, a root) is resolved whole.
fn entry(path: &Path) -> io::Result<PathBuf> {
    match path.file_name() {
        Some(name) => Ok(fs::canonicalize(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.join(name)),
        None => fs::canonicalize(path),
    }
}

/// [`in_storage`] asked of the directory entry `path` names ([`entry`]: what
/// the store would remove or replace at that name, a link among them; review
/// C99) and of what it leads to ([`resolved`]). A path whose directory is not
/// there names nothing in `store` yet; any other error resolving it is
/// [`Storage::Unverified`] (review C100).
fn in_storage_by_name(path: &Path, store: &Path) -> Option<Storage> {
    for named in [entry(path), resolved(path)] {
        match named {
            Ok(named) => {
                if let Some(found) = in_storage(path, &named, store) {
                    return Some(found);
                }
            }
            Err(error) if absent(&error) => {}
            Err(error) => return Some(Storage::Unverified(error)),
        }
    }
    None
}

/// Whether a payload file is endpoint storage, for `pair`'s guards: `given`
/// is the path as the operator gave it, `named` where it leads ([`resolved`];
/// for `--payload-out` its directory resolved and its own name, since the
/// file replaces a link at its name; [`entry`]), and `store` the endpoint's
/// directory as the store resolved it.
///
/// [`Storage::Own`]: `named`, or a directory above it, is the endpoint's
/// directory by [`is_same`]; or, on Unix, it or a directory above it is a
/// directory under the endpoint's, by device and inode ([`under_by_identity`]),
/// so that an alias of one of them alone (a bind mount) is told too (review
/// C95). [`Storage::Locked`]: a directory above `given` as given, or above
/// `named`, holds a `lock` file held locked through another open file
/// ([`locked_elsewhere`]): this store's, through a name the other tests do
/// not tell; another open store's; or, a refusal too many, another
/// program's (review C94: a lock seen is not taken for a name of this
/// directory, and the refusal says what was seen). [`Storage::Unverified`]:
/// the walk under the endpoint's directory or a lock probe could not
/// finish (review C100): what cannot be shown to be outside is not taken to
/// be.
fn in_storage(given: &Path, named: &Path, store: &Path) -> Option<Storage> {
    if named.ancestors().any(|dir| is_same(dir, store)) {
        return Some(Storage::Own);
    }
    match under_by_identity(named, store) {
        Ok(true) => return Some(Storage::Own),
        Ok(false) => {}
        Err(error) => return Some(Storage::Unverified(error)),
    }
    for dir in given.ancestors().chain(named.ancestors()) {
        match locked_elsewhere(&dir.join(STORE_LOCK)) {
            Ok(false) => {}
            Ok(true) => return Some(Storage::Locked(dir.to_path_buf())),
            Err(error) => return Some(Storage::Unverified(error)),
        }
    }
    None
}

/// Whether `named` or a directory above it is a directory in the tree under
/// `store` (`store` itself included), told by device and inode: every
/// directory under `store` is visited once (by identity, so a mount of a
/// directory inside itself ends), and links are not followed. A directory
/// on the way that cannot be read or listed, an entry that cannot be
/// read, or a directory above `named` that cannot be looked at (other than
/// one not there) is an error (review C100): the tree was not all seen, and
/// the caller refuses rather than take an incomplete search for a negative.
///
/// Recorded limits: on Windows, where the standard library gives no stable
/// identity, there is no such comparison (`Ok(false)`), and the paths alone
/// are compared ([`is_same`]); the aliases of a directory there that are not
/// resolved to its path are shares and mapped drives, refused by
/// [`not_on_a_network`] before this. A directory changed while it is walked
/// is seen as it was when listed.
#[cfg(unix)]
fn under_by_identity(named: &Path, store: &Path) -> io::Result<bool> {
    use std::collections::HashSet;
    use std::os::unix::fs::MetadataExt;
    let id = |metadata: &fs::Metadata| (metadata.dev(), metadata.ino());
    let mut above = HashSet::new();
    for dir in named.ancestors() {
        match fs::symlink_metadata(dir) {
            Ok(metadata) => {
                above.insert(id(&metadata));
            }
            Err(error) if absent(&error) => {}
            Err(error) => return Err(error),
        }
    }
    let (mut seen, mut next) = (HashSet::new(), vec![store.to_path_buf()]);
    while let Some(dir) = next.pop() {
        let metadata = fs::symlink_metadata(&dir)?;
        if !metadata.is_dir() || !seen.insert(id(&metadata)) {
            continue;
        }
        if above.contains(&id(&metadata)) {
            return Ok(true);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                next.push(entry.path());
            }
        }
    }
    Ok(false)
}

#[cfg(not(unix))]
fn under_by_identity(_: &Path, _: &Path) -> io::Result<bool> {
    Ok(false)
}

/// The content of a `--payload-in` file, unchanged, once the file exists:
/// the peer's payload bytes (spec 06, "A pairing payload on a file": "the
/// payload is the whole content of the file. It ends where the file
/// ends."). An empty file is a payload of no bytes, which spec 01 rejects,
/// not a file still to come. At most [`PAYLOAD_FILE_READ`] bytes are read.
/// Only a regular file is read: anything else (a device, a FIFO) is not a
/// completed file; opening a FIFO with no writer would wait without end.
///
/// An absent file is `Ok(None)`; one that is there and is not a regular
/// file or cannot be read is an error, which ends the pairing in the read
/// before this side's payload is published (review C87), and is no payload
/// yet while the file is waited for. Each call asks [`not_on_a_network`]
/// first, on the path as it is now, and reads nothing where it refuses
/// (review C98): `pair` reads `--payload-in` only through here.
fn try_read_payload_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    not_on_a_network(path, false)?;
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut content = Vec::new();
    fs::File::open(path)?.take(PAYLOAD_FILE_READ).read_to_end(&mut content)?;
    Ok(Some(content))
}

/// Where `path` leads, for [`is_same`]: the path resolved by the system
/// (`fs::canonicalize`: links and junctions followed, `.` and `..` taken,
/// and on Windows the case and the long names as stored) where it exists;
/// else its directory so resolved, joined to its name exactly as given.
fn resolved(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or(error)?;
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            Ok(fs::canonicalize(parent)?.join(name))
        }
        resolved => resolved,
    }
}

/// Whether two resolved paths (see [`resolved`]) lead to one file or
/// directory: the same path, component by component, or, on Unix, the same
/// device and inode, which also tells a hard link, a bind mount and a
/// spelling a case-folding volume resolves to the same entry. The one test
/// for both of `pair`'s guards, so that they cannot drift apart.
///
/// Limits, recorded: on Windows the standard library has no stable file
/// identity (its volume serial number and file index are unstable), and
/// the project adds no dependency and no `unsafe`, so there the path is the
/// whole test: a hard link to the file, and a path through a network share
/// that leads back to this machine (`\\localhost\D$\...`, resolved to that
/// share and not to `D:\`), are not told to be the same here. `pair` asks
/// the lock probes as well ([`locked_elsewhere`], [`one_file_by_lock`]),
/// which tell those where the files are there.
///
/// What neither tells, recorded (round 43; round 44: a share path is now
/// refused before either is asked, by [`not_on_a_network`]): (1) a `--payload-in`
/// file not there yet, named by `--payload-out` another way (another case
/// on a case-folding directory): there is no file to lock, and the names
/// are compared as given; the demo then reads back its own payload, which
/// spec 01 rejects (`E` is the receiver's own), and the pairing stays open.
/// (2) A directory inside the endpoint's reached through an alias of that
/// directory alone: on Unix (a bind mount of it) now told by
/// [`under_by_identity`] (review C95); on Windows a share or a drive mapped
/// to one is refused as a share, and no other such alias is known that
/// `fs::canonicalize` does not resolve. (3) What [`locked_elsewhere`]
/// cannot see.
fn is_same(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    let same_inode = || {
        use std::os::unix::fs::MetadataExt;
        matches!((fs::metadata(a), fs::metadata(b)), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
    };
    #[cfg(not(unix))]
    let same_inode = || false;
    a == b || same_inode()
}

/// The name of the file an open `FileStore` holds locked in its directory
/// (the store's own table of files: "`lock`: Held, with an exclusive lock,
/// while a `FileStore` is open").
const STORE_LOCK: &str = "lock";

/// Whether the regular file at `path` is held locked through another open
/// file: it is opened for reading by this path and an exclusive lock is
/// tried on it with the standard library's `File::try_lock` (on Windows
/// `LockFileEx`, on Linux and the Apple platforms `flock`), which reports
/// `WouldBlock` when another open of the same file holds a lock, in this
/// process or another. A lock belongs to the file, not to the name, so the
/// other open may have used any name of it: another case, a short name, a
/// junction or link, a hard link, or a path through this machine's own
/// share (`\\localhost\D$\...`, tested). A lock taken here is released at
/// once. Only a regular file is opened (a FIFO would wait for a writer), and
/// nothing is created: no such file, or something else than a regular file
/// there, is `Ok(false)`. Any other error (the file cannot be looked at or
/// opened, a lock the system does not support or refuses) is returned, and
/// the caller refuses (review C100): the probe has then shown nothing.
///
/// What it cannot see, recorded: a file system whose locks are not shared
/// by every name of a file within one process (on Linux, NFS, where `flock`
/// is a record lock of the process), where [`is_same`] (device and inode on
/// Unix) is the test. A lock another program holds is seen as held too:
/// [`one_file_by_lock`] tells that from its own lock, and the store guard
/// ([`in_storage`]) says in its refusal that a lock was seen, not which.
fn locked_elsewhere(path: &Path) -> io::Result<bool> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error) if absent(&error) => return Ok(false),
        Err(error) => return Err(error),
    }
    let file = fs::File::open(path)?;
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(false)
        }
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Whether the files at `a` and `b`, both there, are one file, told by a
/// lock: a shared lock is taken on `a` (readers are not stopped), and
/// [`locked_elsewhere`] asked of `b`; if `b` is held, the lock on `a` is
/// released and `b` asked again: held only while that lock was, `b` was
/// held by it, so the two are one file; held still, it is held by some
/// other lock, and no identity is shown (review C94: a distinct file another
/// program holds locked is not taken for `a`). Nothing is left locked. `a`
/// or `b` not there, or not a regular file: `Ok(false)`, and [`is_same`] is
/// the test. Any other error (`a` cannot be opened or locked, say because
/// another program holds it locked; `b` cannot be probed) is returned, and
/// the caller refuses (review C100): no answer is not taken for "two files".
///
/// Recorded limit: a lock another program takes or drops on `b` between the
/// two questions could be read as this one; the answer is then a refusal
/// too many or, where [`is_same`] does not tell, none, and round 41's read
/// of the `--payload-in` file before anything is published still keeps the
/// peer's bytes.
fn one_file_by_lock(a: &Path, b: &Path) -> io::Result<bool> {
    let unread = |error: io::Error| io::Error::new(error.kind(), format!("cannot read {}: {error}", shown(a)));
    match fs::metadata(a) {
        Ok(metadata) if metadata.is_file() => {}
        Ok(_) => return Ok(false),
        Err(error) if absent(&error) => return Ok(false),
        Err(error) => return Err(unread(error)),
    }
    let file = fs::File::open(a).map_err(unread)?;
    file.try_lock_shared().map_err(|error| io::Error::new(io::ErrorKind::WouldBlock, format!("cannot lock {} to tell it apart: {error}", shown(a))))?;
    let held = locked_elsewhere(b);
    let _ = file.unlock();
    Ok(held? && !locked_elsewhere(b)?)
}

/// Words a person can act on, added to a rejection of a payload file whose
/// content looks like the text form (say a file written by an older demo
/// or by hand): a payload file holds the bytes, not the text. Only an
/// explanation: the ceremony has already decided.
fn file_rejection_hint(error: &PairingError, content: &[u8]) -> &'static str {
    let textual = !content.is_empty()
        && content.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=' || b.is_ascii_whitespace());
    if matches!(error, PairingError::Rejected(_)) && textual {
        " (the file holds text; a payload file holds the payload bytes and nothing else, so type the text instead)"
    } else {
        ""
    }
}

/// Words a person can act on, added to a rejection of pairing text when
/// the cause is one spec 01 names. Only an explanation: the ceremony has
/// already decided.
fn rejection_hint(error: &PairingError, text: &str) -> &'static str {
    if *error != PairingError::Rejected(Reject::Text) {
        ""
    } else if text.chars().any(char::is_whitespace) {
        " (it has a space, tab or line break in it, and spec 01 accepts the text only exactly as shown)"
    } else if text.contains('=') {
        " (it has = padding in it, which spec 01 does not allow)"
    } else if !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        " (it has a character that is not a letter, a digit, - or _)"
    } else {
        " (a character is missing, extra or changed)"
    }
}

/// What the demo counts per peer, for `/status`.
#[derive(Default)]
struct Counters {
    sent: u64,
    delivered: u64,
    handshakes: u64,
    sessions: u64,
    /// Validation attempts that succeeded: one per [`Event::Validated`].
    validated: u64,
}

fn status(
    endpoint: &Endpoint<FileStore>,
    pool: &UdpPool,
    mapping: Option<&PortMapping>,
    lan: Option<&LanDiscovery>,
    counters: &BTreeMap<PeerId, Counters>,
) {
    for peer in endpoint.peers() {
        let (Some(pair), Some(addresses)) = (endpoint.pair(peer), endpoint.addresses(peer)) else { continue };
        let current = addresses.current().map_or("none".to_string(), |a| a.to_string());
        let ver = if pair.record().version() >= 2 { "v2 PQ" } else { "v1 legacy" };
        println!(
            "peer {peer} ({ver}): session {}, current address {current}, {} candidate(s), believed reachable: {}{}",
            if pair.has_session() { "yes" } else { "no" },
            addresses.candidates().len(),
            endpoint.believes_reachable(peer),
            if endpoint.is_stopped(peer) { ", STOPPED" } else { "" },
        );
        let c = counters.get(&peer);
        println!(
            "    counters: sent {} delivered {} handshakes started {} sessions {}; holders {:?}, relay holder {:?}, sealed n {} a {}",
            c.map_or(0, |c| c.sent),
            c.map_or(0, |c| c.delivered),
            c.map_or(0, |c| c.handshakes),
            c.map_or(0, |c| c.sessions),
            endpoint.holders(peer).iter().map(|h| h.0).collect::<Vec<_>>(),
            endpoint.relay_holder(peer).map(|h| h.0),
            pair.next_counter(),
            pair.acknowledged(),
        );
        // A line of its own, so that the line above keeps its form.
        println!("    validations succeeded {}", c.map_or(0, |c| c.validated));
        if endpoint.is_knocking(peer) {
            println!("    knocking: active");
        }
        for candidate in addresses.candidates() {
            println!(
                "    {} rx {} tx {} cold probes spent {} rendezvous probes spent {}",
                candidate.address(),
                candidate.rx(),
                candidate.tx(),
                candidate.probes(),
                candidate.rendezvous_sent()
            );
        }
    }
    if !endpoint.held().is_empty() {
        println!("held for others: {} datagram(s)", endpoint.held().len());
    }
    if let Some(v6) = pool.v6().and_then(|b| b.local().ok()) {
        println!("ipv6: {v6}");
    }
    if let Some(pm) = mapping {
        println!(
            "portmap: {} via {} ({} hop(s), public={})",
            pm.external_addr(),
            pm.protocol(),
            pm.hops().len(),
            pm.is_public()
        );
    }
    if let Some(l) = lan {
        println!("lan discovery: {} listener(s) on {}", l.listener_count(), l.local_v4());
    }
    println!("end status");
}

/// Reports to the endpoint the local address each pair's packets leave
/// from now. See the module documentation for what this catches.
fn check_local(endpoint: &mut Endpoint<FileStore>, pool: &UdpPool, now: Duration) {
    for peer in endpoint.peers() {
        let Some(current) = endpoint.addresses(peer).and_then(|a| a.current()) else { continue };
        if let Ok(Some(local)) = pool.local_toward(&current) {
            endpoint.local_report(peer, local, now);
        }
    }
}

fn run_lan_sync_and_probe(endpoint: &mut Endpoint<FileStore>, pool: &UdpPool, lan: &mut LanDiscovery, now: Duration) {
    let mut channels = Vec::new();
    for peer in endpoint.peers() {
        if let Some((group, lp, sp)) = endpoint.lan_channel(peer) {
            channels.push((peer, group, lp, sp));
        }
    }
    lan.sync(&channels);
    let Some(v4) = pool.v4() else { return };
    for (peer, group, _lp, sp) in channels {
        for packet in endpoint.lan_probe_packets(peer, now) {
            let _ = lan.probe(v4, group, sp, &packet);
        }
    }
}

fn run(arguments: &Arguments) -> Result<(), String> {
    let out = Out { json: arguments.json, start: Instant::now() };
    let store = FileStore::open(&arguments.dir).map_err(|e| format!("cannot open {}: {e}", shown(&arguments.dir)))?;
    let bearer = bind(arguments, &out)?;
    let (mut pool, mut mapping) = setup_pool(arguments, bearer, &out)?;
    let timer = Timer(Instant::now());
    let (mut endpoint, refused) =
        Endpoint::start(store, options(arguments, &pool)?, timer.now()).map_err(|e| e.to_string())?;
    if arguments.allow_v1_intro {
        endpoint.set_allow_legacy_v1_introductions(true);
    }
    for peer in refused {
        println!("warning: the stored state of peer {peer} is damaged; it was not started. Pair again.");
    }
    if arguments.knock {
        endpoint.set_knock_policy(KnockPolicy::surgical());
    }
    let mut lan = if arguments.lan {
        pool.v4()
            .and_then(|b| b.local().ok())
            .and_then(|sa| match sa.ip() {
                IpAddr::V4(v4) => Some(LanDiscovery::new(v4, true)),
                IpAddr::V6(_) => None,
            })
    } else {
        None
    };
    if let Some(l) = &mut lan {
        run_lan_sync_and_probe(&mut endpoint, &pool, l, timer.now());
    }
    // Asked to run without a stored last address, the demo does not run
    // while one it could not erase may still be stored (spec 04 check 31).
    if !arguments.last_address && !endpoint.unerased_last_addresses().is_empty() {
        return Err(format!("could not erase stored last addresses for {:?}", endpoint.unerased_last_addresses()));
    }
    let peers = endpoint.peers();
    let Some(mut selected) = peers.first().copied() else {
        if let Some(pm) = &mut mapping {
            pm.unmap();
        }
        return Err("no pairs here yet: run `mdp-demo pair` first".to_string());
    };
    println!("{} pair(s). Lines go to peer {selected}. /to <n>, /status, /check, /quit", peers.len());
    out.event("ready", &[("pairs", peers.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","))]);
    let mut counters: BTreeMap<PeerId, Counters> = BTreeMap::new();
    let mut sessions: BTreeMap<PeerId, bool> = BTreeMap::new();

    let (lines, typed) = mpsc::channel::<Option<String>>();
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if lines.send(Some(line)).is_err() {
                return;
            }
        }
        let _ = lines.send(None);
    });

    let mut waiting: VecDeque<(PeerId, String)> = VecDeque::new();
    let mut noted: Option<(PeerId, Offer)> = None;
    let mut input_open = true;
    let mut last_check = timer.now();
    let mut last_lan = timer.now();
    let (mut last_timer, mut last_wall) = (timer.now(), SystemTime::now());
    let mut receive_error_noted = false;
    loop {
        let now = timer.now();
        // An endpoint whose timer missed a suspension discards its
        // sessions when it resumes (spec 02).
        let wall = SystemTime::now();
        let wall_passed = wall.duration_since(last_wall).unwrap_or_default();
        if wall_passed > now.saturating_sub(last_timer) + SUSPENSION {
            println!("resumed after a suspension the timer did not count: sessions discarded");
            endpoint.resumed(now);
        }
        (last_timer, last_wall) = (now, wall);

        // Renew automatic router port mapping before expiry.
        if let Some(pm) = &mut mapping
            && pm.renewal_due(Instant::now())
        {
            match pm.renew() {
                Ok(ext) => {
                    out.event("portmap_renewed", &[("addr", ext.to_string())]);
                }
                Err(e) => {
                    out.event("portmap_failed", &[("reason", e.to_string())]);
                }
            }
        }

        // What was typed.
        loop {
            match typed.try_recv() {
                Ok(Some(line)) => {
                    let line = line.trim_end_matches(['\r', '\n']).to_string();
                    if line == "/quit" {
                        // What the lines before it caused is shown first.
                        flush(&mut endpoint, &pool, &out, &mut counters, Via::Unknown);
                        if let Some(pm) = &mut mapping {
                            pm.unmap();
                        }
                        return Ok(());
                    } else if line == "/status" {
                        status(&endpoint, &pool, mapping.as_ref(), lan.as_ref(), &counters);
                    } else if line.starts_with('/')
                        && command(&line, &mut endpoint, &mut pool, &mut mapping, &mut lan, &mut selected, arguments, &out, &mut counters, now)
                    {
                        // Done.
                    } else if line == "/check" {
                        check_local(&mut endpoint, &pool, now);
                        println!("local addresses reported");
                    } else if let Some(number) = line.strip_prefix("/to ") {
                        match number.trim().parse::<u64>().ok().map(PeerId).filter(|p| endpoint.peers().contains(p)) {
                            Some(peer) => {
                                selected = peer;
                                println!("lines go to peer {selected}");
                            }
                            None => println!("no such peer"),
                        }
                    } else if line.starts_with('/') {
                        // Never a line for the peer: it may be a command
                        // mistyped, with an address in it.
                        println!("unknown command: nothing was sent");
                    } else if !line.is_empty() {
                        if waiting.len() < WAITING_LINES {
                            waiting.push_back((selected, line));
                        } else {
                            println!("too many lines are waiting; this one was dropped");
                        }
                    }
                }
                Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                    input_open = false;
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        if !input_open && waiting.is_empty() {
            if let Some(pm) = &mut mapping {
                pm.unmap();
            }
            return Ok(());
        }

        if now.saturating_sub(last_check) >= LOCAL_CHECK_EVERY {
            last_check = now;
            check_local(&mut endpoint, &pool, now);
        }
        if let Some(l) = &mut lan {
            for (packet, source) in l.poll() {
                endpoint.receive(&packet, Some(source), timer.now());
                flush(&mut endpoint, &pool, &out, &mut counters, Via::Udp(source));
            }
            if now.saturating_sub(last_lan) >= LAN_PROBE_EVERY {
                last_lan = now;
                run_lan_sync_and_probe(&mut endpoint, &pool, l, now);
            }
        }
        endpoint.tick(now);

        // Offer the oldest waiting line. The endpoint keeps nothing: a line
        // it did not send stays here and is offered again.
        while let Some((peer, line)) = waiting.front().cloned() {
            let offer = endpoint.send(peer, line.as_bytes(), now);
            match offer {
                Offer::Sent | Offer::SentAndHandshakeStarted => {
                    println!("sent to peer {peer}: {line}");
                    counters.entry(peer).or_default().sent += 1;
                    out.event("sent", &[("peer", peer.to_string()), ("len", line.len().to_string()), ("hex", hex(line.as_bytes()))]);
                    if offer == Offer::SentAndHandshakeStarted {
                        counters.entry(peer).or_default().handshakes += 1;
                        out.event("handshake_started", &[("peer", peer.to_string())]);
                    }
                    waiting.pop_front();
                    noted = None;
                    continue;
                }
                Offer::NotSent(NotSent::TooLong | NotSent::UnknownPeer | NotSent::Stopped | NotSent::Failed) => {
                    println!("not sent to peer {peer} ({offer:?}): {line}");
                    out.event("not_sent", &[("peer", peer.to_string()), ("reason", format!("{offer:?}"))]);
                    waiting.pop_front();
                    continue;
                }
                Offer::HandshakeStarted | Offer::ValidationStarted | Offer::NotSent(_) => {
                    // While a handshake or a validation is under way the
                    // line simply waits for it.
                    let under_way = endpoint.pair(peer).is_some_and(|pair| pair.unfinished().is_some())
                        || endpoint.addresses(peer).is_some_and(|a| a.attempt_target().is_some());
                    let started = matches!(offer, Offer::HandshakeStarted | Offer::ValidationStarted);
                    if noted != Some((peer, offer)) && (started || !under_way) {
                        if offer == Offer::HandshakeStarted {
                            counters.entry(peer).or_default().handshakes += 1;
                            out.event("handshake_started", &[("peer", peer.to_string())]);
                        } else if !started {
                            out.event("not_sent", &[("peer", peer.to_string()), ("reason", format!("{offer:?}")), ("waits", "yes".to_string())]);
                        }
                        match offer {
                            Offer::HandshakeStarted => println!("peer {peer}: starting a handshake"),
                            Offer::ValidationStarted => println!("peer {peer}: validating its address"),
                            Offer::NotSent(NotSent::NoCredit) => println!("peer {peer}: no sealed credit left"),
                            _ => println!("peer {peer}: no way to reach it now; the line waits until it sends"),
                        }
                        noted = Some((peer, offer));
                    }
                    break;
                }
            }
        }

        flush(&mut endpoint, &pool, &out, &mut counters, Via::Unknown);
        // Sessions that began or ended.
        for peer in endpoint.peers() {
            let now_has = endpoint.pair(peer).is_some_and(|p| p.has_session());
            if sessions.insert(peer, now_has).unwrap_or(false) != now_has {
                if now_has {
                    counters.entry(peer).or_default().sessions += 1;
                    out.event("session", &[("peer", peer.to_string())]);
                } else {
                    out.event("session_ended", &[("peer", peer.to_string())]);
                }
            }
        }

        // Wait for a packet, no longer than until the next timer.
        let now = timer.now();
        let until_timer = endpoint.next_timer().map_or(LONGEST_SLEEP, |at| at.saturating_sub(now));
        let mut wait = until_timer.min(LONGEST_SLEEP);
        for _ in 0..64 {
            match pool.receive_any(wait) {
                Ok(Received::Packet(packet, source)) => {
                    endpoint.receive(&packet, Some(source), timer.now());
                    flush(&mut endpoint, &pool, &out, &mut counters, Via::Udp(source));
                    wait = Duration::from_millis(1);
                }
                // Back to the timers: a dropped payload is no input, and
                // waiting on for more must not carry the loop past a
                // timer that has come due.
                Ok(Received::Dropped) => break,
                Ok(Received::Idle) => break,
                // Spec 06, UDP rule 7: whatever a receive reports, the
                // socket stays open and the endpoint goes on. The bearer
                // swallows the errors it knows a network message causes;
                // one it does not know is said once and otherwise ignored.
                Err(error) => {
                    if !receive_error_noted {
                        eprintln!("note: the socket reported an error, which is ignored: {error}");
                        receive_error_noted = true;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                    break;
                }
            }
        }
    }
}

/// A peer's data as text that is safe to print: every character
/// [`breaks_a_line`] names, the line breaks and the escape character among
/// them, is written as an escape, so that what a peer sends cannot drive
/// the terminal or pass for a line of the demo's own.
fn printable(data: &[u8]) -> String {
    let mut text = String::with_capacity(data.len());
    for character in String::from_utf8_lossy(data).chars() {
        if breaks_a_line(character) {
            text.extend(character.escape_unicode());
        } else {
            text.push(character);
        }
    }
    text
}

/// Whether `character` is one [`printable`] and the JSON events write as an
/// escape: a control character (`\n`, `\r`, U+0085 and the escape character
/// among them), or U+2028 or U+2029, which some line readers also take as
/// the end of a line.
fn breaks_a_line(character: char) -> bool {
    character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
}

/// A path or an argument as the operator gave it, as text that is safe to
/// print, as [`printable`] makes a peer's data: a line break in a name
/// cannot split the line it is printed in, or pass for a line or an event
/// of the demo's own (review C26). What is used is the path itself,
/// unchanged; only what is printed is escaped.
fn shown(given: impl AsRef<std::ffi::OsStr>) -> String {
    printable(given.as_ref().to_string_lossy().as_bytes())
}

/// What the demo knows of how the data a flush takes out arrived: the
/// operation that produced it. It does not know whether a UDP packet was
/// the peer's own or a holder's Deliver: the endpoint does not say.
#[derive(Clone, Copy)]
enum Via {
    /// The one UDP packet just given to [`Endpoint::receive`], from this
    /// source.
    Udp(Address),
    /// The one file just given to [`Endpoint::receive_file`].
    File,
    /// Any other operation, or several.
    Unknown,
}

/// Hands the endpoint's packets to the bearer pool and prints what it reports.
/// `via` is the operation since the last flush; see [`Via`].
fn flush(endpoint: &mut Endpoint<FileStore>, pool: &UdpPool, out: &Out, counters: &mut BTreeMap<PeerId, Counters>, via: Via) {
    while let Some(transmit) = endpoint.poll_transmit() {
        // Delivery is best effort, and an error that reflects a message
        // from the network changes nothing (spec 06, UDP rule 7).
        let _ = pool.send(&transmit.packet, &transmit.to);
    }
    while let Some(event) = endpoint.poll_event() {
        match event {
            Event::Data { peer, data } => {
                println!("[peer {peer}] {}", printable(&data));
                counters.entry(peer).or_default().delivered += 1;
                let mut fields = vec![("peer", peer.to_string()), ("len", data.len().to_string()), ("hex", hex(&data))];
                match via {
                    Via::Udp(source) => fields.extend([("via", "udp".to_string()), ("from", source.to_string())]),
                    Via::File => fields.push(("via", "file".to_string())),
                    Via::Unknown => {}
                }
                out.event("delivered", &fields);
            }
            Event::Validated { peer, address } => {
                println!("peer {peer}: reachable at {address}");
                counters.entry(peer).or_default().validated += 1;
                out.event("validated", &[("peer", peer.to_string()), ("addr", address.to_string())]);
            }
            Event::Stopped { peer } => {
                println!("peer {peer}: storage failed; the pair is stopped. Pair again.");
                out.event("stopped", &[("peer", peer.to_string())]);
            }
        }
    }
    // Introductions (spec 07): what the application is told. The demo
    // answers nothing by itself: `/accept`, `/refuse`, `/confirm` and
    // `/reject` are the person's.
    while let Some(notice) = endpoint.poll_introduction() {
        match notice {
            Notice::Offered { peer, handle } => {
                println!("peer {peer} offers an introduction ({handle}): /accept {} or /refuse {}", handle.0, handle.0);
                out.event("intro_offered", &[("peer", peer.to_string()), ("handle", handle.0.to_string())]);
            }
            Notice::Code { peer, handle, code, role } => {
                println!("introduction {handle} by peer {peer}: code {code} ({role:?}). /confirm {} <new peer number> or /reject {}", handle.0, handle.0);
                out.event(
                    "intro_code",
                    &[("peer", peer.to_string()), ("handle", handle.0.to_string()), ("code", code), ("role", format!("{role:?}").to_lowercase())],
                );
            }
            other => {
                println!("introduction: {other:?}");
                out.event("intro_ended", &[("peer", other.peer().to_string()), ("notice", format!("{other:?}"))]);
            }
        }
    }
    let _ = io::stdout().flush();
}

/// The commands of milestones 1 to 4 beyond the first ones. Returns whether
/// the line was one of them.
#[allow(clippy::too_many_arguments)]
fn command(
    line: &str,
    endpoint: &mut Endpoint<FileStore>,
    pool: &mut UdpPool,
    mapping: &mut Option<PortMapping>,
    lan: &mut Option<LanDiscovery>,
    selected: &mut PeerId,
    arguments: &Arguments,
    out: &Out,
    counters: &mut BTreeMap<PeerId, Counters>,
    now: Duration,
) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let number = |i: usize| words.get(i).and_then(|w| w.parse::<u64>().ok());
    let peer = |i: usize| number(i).map(PeerId);
    match words.first().copied() {
        Some("/echo") => out.event("echo", &[("token", words[1..].join(" "))]),
        Some("/holder") => {
            let pair = peer(2).unwrap_or(*selected);
            match peer(1) {
                Some(holder) if endpoint.set_holders(pair, &[holder]) => {
                    println!("peer {pair}: registered with holder {holder}");
                    out.event("holder", &[("peer", pair.to_string()), ("holder", holder.to_string())]);
                }
                _ => println!("usage: /holder <holder> [<peer>]"),
            }
        }
        Some("/knock") => {
            // /knock [<peer>] [<ip:port>]
            let mut target_peer = *selected;
            let mut target_addr: Option<Address> = None;
            if let Some(arg1) = words.get(1) {
                if let Ok(sock) = arg1.parse::<std::net::SocketAddr>() {
                    target_addr = Some(Address::from_socket(sock));
                } else if let Ok(p) = arg1.parse::<u64>() {
                    target_peer = PeerId(p);
                    if let Some(arg2) = words.get(2)
                        && let Ok(sock) = arg2.parse::<std::net::SocketAddr>()
                    {
                        target_addr = Some(Address::from_socket(sock));
                    }
                }
            }
            if !endpoint.knock_policy().enabled {
                endpoint.set_knock_policy(KnockPolicy::surgical());
            }
            if endpoint.knock(target_peer, target_addr, now) {
                println!("peer {target_peer}: knocking started");
                out.event("knock", &[("peer", target_peer.to_string())]);
            } else {
                println!("peer {target_peer}: could not start knock");
            }
        }
        Some("/candidate") => {
            let Some(sock) = words.get(1).and_then(|w| w.parse::<std::net::SocketAddr>().ok()) else {
                println!("usage: /candidate <ip:port> [<peer>]");
                return true;
            };
            let target_peer = peer(2).unwrap_or(*selected);
            let addr = Address::from_socket(sock);
            if endpoint.add_candidate(target_peer, addr) {
                println!("peer {target_peer}: added candidate {addr}");
                out.event("candidate", &[("peer", target_peer.to_string()), ("addr", addr.to_string())]);
            } else {
                println!("peer {target_peer}: candidate rejected");
            }
        }
        Some("/portmap") => {
            let Some(v4) = pool.v4().and_then(|b| b.local().ok()) else {
                println!("no IPv4 bearer bound");
                return true;
            };
            let mut cfg = MapConfig::new(v4.ip(), v4.port());
            cfg.gateway = arguments.gateway;
            match portmap::map_udp(&cfg) {
                Ok(pm) => {
                    let ext = pm.external_addr();
                    let proto = pm.protocol().to_string();
                    let hops = pm.hops().len();
                    let public = pm.is_public();
                    let mut adv = pool.advertised().to_vec();
                    adv.retain(|a| *a != ext);
                    adv.insert(0, ext);
                    pool.set_advertised(adv);
                    println!("portmap: {ext} via {proto} ({hops} hop(s), public={public})");
                    out.event("portmap", &[("addr", ext.to_string()), ("proto", proto), ("hops", hops.to_string()), ("public", public.to_string())]);
                    if let Some(old) = mapping.replace(pm) {
                        let mut old = old;
                        old.unmap();
                    }
                }
                Err(e) => {
                    println!("portmap failed: {e}");
                    out.event("portmap_failed", &[("reason", e.to_string())]);
                }
            }
        }
        Some("/bind6") => {
            let Some(ip6) = words.get(1).and_then(|w| w.parse::<std::net::Ipv6Addr>().ok()).filter(|ip| !ip.is_unspecified()) else {
                println!("usage: /bind6 <ipv6>");
                return true;
            };
            match UdpBearer::bind(IpAddr::V6(ip6), arguments.port, None) {
                Ok(b6) => {
                    let addr = b6.local().map(|a| a.to_string()).unwrap_or_default();
                    pool.set_v6(Some(b6));
                    if let Ok(bearers) = pool.bearers() {
                        endpoint.set_bearers(bearers);
                    }
                    println!("bound6 {addr}");
                    out.event("bound6", &[("addr", addr)]);
                }
                Err(e) => out.event("error", &[("what", format!("cannot bind IPv6 {ip6}: {e}"))]),
            }
        }
        Some("/lan") => {
            if lan.is_none()
                && let Some(IpAddr::V4(v4)) = pool.v4().and_then(|b| b.local().ok()).map(|sa| sa.ip())
            {
                *lan = Some(LanDiscovery::new(v4, true));
            }
            if let Some(l) = lan {
                run_lan_sync_and_probe(endpoint, pool, l, now);
                println!("lan discovery probe sent ({} listener(s))", l.listener_count());
            } else {
                println!("no IPv4 bearer bound for LAN discovery");
            }
        }
        Some("/file-out") => {
            let (Some(path), Some(text)) = (words.get(1), line.splitn(3, ' ').nth(2)) else {
                println!("usage: /file-out <path> <text>");
                return true;
            };
            match endpoint.send_file(*selected, text.as_bytes(), now) {
                Ok(packet) => match mdp::file::write(Path::new(path), &packet) {
                    Ok(()) => {
                        println!("wrote {} bytes for peer {selected} to {path}", packet.len());
                        out.event("file_written", &[("peer", selected.to_string()), ("path", path.to_string()), ("len", packet.len().to_string())]);
                    }
                    Err(error) => out.event("error", &[("what", format!("cannot write {path}: {error}"))]),
                },
                Err(refusal) => {
                    println!("no file for peer {selected}: {refusal}");
                    out.event("file_refused", &[("peer", selected.to_string()), ("reason", format!("{refusal:?}"))]);
                }
            }
        }
        Some("/ack-file") => {
            let Some(path) = words.get(1) else {
                println!("usage: /ack-file <path>");
                return true;
            };
            match endpoint.acknowledgement_file(*selected, now) {
                Ok(packet) => match mdp::file::write(Path::new(path), &packet) {
                    Ok(()) => out.event("file_written", &[("peer", selected.to_string()), ("path", path.to_string()), ("len", packet.len().to_string())]),
                    Err(error) => out.event("error", &[("what", format!("cannot write {path}: {error}"))]),
                },
                Err(refusal) => out.event("file_refused", &[("peer", selected.to_string()), ("reason", format!("{refusal:?}"))]),
            }
        }
        Some("/file-in") => {
            let Some(path) = words.get(1) else {
                println!("usage: /file-in <path>");
                return true;
            };
            match mdp::file::read(Path::new(path)) {
                Ok(content) => {
                    // What came before is taken out first, so that the data
                    // taken out after the read is the file's.
                    flush(endpoint, pool, out, counters, Via::Unknown);
                    let result = match endpoint.receive_file(&content, now) {
                        FileRead::Opened => "opened",
                        FileRead::NothingOpened => "nothing",
                    };
                    flush(endpoint, pool, out, counters, Via::File);
                    println!("read {path}: {result}");
                    out.event("file_read", &[("path", path.to_string()), ("result", result.to_string())]);
                }
                Err(error) => out.event("error", &[("what", format!("cannot read {path}: {error}"))]),
            }
        }
        Some("/bind") => {
            let Some(ip) = words.get(1).and_then(|w| w.parse::<IpAddr>().ok()).filter(|ip| !ip.is_unspecified()) else {
                println!("usage: /bind <ip>, an address of this machine");
                return true;
            };
            let current_bearer = match ip {
                IpAddr::V4(_) => pool.v4(),
                IpAddr::V6(_) => pool.v6(),
            };
            let Some(port) = current_bearer.and_then(|b| b.port().ok()) else {
                println!("no matching bearer bound for {ip}");
                return true;
            };
            if current_bearer.is_some_and(|b| b.local().is_ok_and(|a| a.ip() == ip)) {
                println!("already bound to {ip}");
                return true;
            }
            // The same port on the new address; the old socket is closed
            // once the new one is bound, so that a failure leaves the demo
            // where it was.
            let replacement = UdpBearer::bind(ip, Some(port), None);
            match replacement {
                Ok(new) => {
                    // The address the packets left from until now is
                    // reported first: the endpoint takes a pair's first
                    // report as a baseline only, so without it a move made
                    // before the first periodic check would tell no peer.
                    check_local(endpoint, pool, now);
                    let addr = new.local().map(|a| a.to_string()).unwrap_or_default();
                    match ip {
                        IpAddr::V4(v4) => {
                            pool.set_v4(Some(new));
                            if let Some(l) = lan {
                                l.set_local_v4(v4);
                            }
                        }
                        IpAddr::V6(_) => pool.set_v6(Some(new)),
                    }
                    let _ = fs::write(arguments.dir.join(BIND_FILE), ip.to_string());
                    check_local(endpoint, pool, now);
                    println!("bound {addr}");
                    out.event("rebound", &[("addr", addr)]);
                }
                Err(error) => out.event("error", &[("what", format!("cannot bind {ip}:{port}: {error}"))]),
            }
        }
        Some("/introduce") => match (peer(1), peer(2)) {
            (Some(first), Some(second)) => match endpoint.introduce(first, second, now) {
                Ok(()) => println!("introducing peer {first} to peer {second}"),
                Err(error) => out.event("error", &[("what", format!("introduce: {error:?}"))]),
            },
            _ => println!("usage: /introduce <first> <second>"),
        },
        Some("/accept") | Some("/refuse") => {
            let Some(handle) = number(1).map(EntryHandle) else { return true };
            let done = if words[0] == "/accept" {
                let hints = pool.hints().unwrap_or_default();
                endpoint.accept_introduction(handle, 0, &hints, now)
            } else {
                endpoint.refuse_introduction(handle, now)
            };
            println!("{} {handle}: {}", &words[0][1..], if done { "done" } else { "no such entry" });
        }
        Some("/confirm") | Some("/reject") => {
            let Some(handle) = number(1).map(EntryHandle) else { return true };
            let result = if words[0] == "/confirm" {
                let Some(as_peer) = peer(2) else {
                    println!("usage: /confirm <handle> <new peer number>");
                    return true;
                };
                let result = endpoint.compare_introduction(handle, Comparison::Match { as_peer }, now);
                if result == Ok(true) {
                    out.event("intro_installed", &[("handle", handle.0.to_string()), ("peer", as_peer.to_string())]);
                }
                result
            } else {
                endpoint.compare_introduction(handle, Comparison::NoMatch, now)
            };
            println!("{} {handle}: {result:?}", &words[0][1..]);
        }
        _ => return false,
    }
    true
}

fn main() -> ExitCode {
    let result = arguments().and_then(|arguments| match arguments.command.as_str() {
        "pair" => pair(&arguments),
        "run" => run(&arguments),
        _ => Err(usage()),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Best effort: an error output that cannot be written does not
            // turn the failure into a panic (review C8).
            let _ = writeln!(io::stderr().lock(), "{message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    /// As `pair` waits for a `--payload-in` file: its content once it is
    /// there, and `None` for an absent file or any error.
    fn read_payload_file(path: &Path) -> Option<Vec<u8>> {
        try_read_payload_file(path).ok().flatten()
    }

    use super::{
        Out, PairingError, Reject, STORE_LOCK, file_rejection_hint, first_payload, locked_elsewhere, on_a_network, one_file_by_lock, printable, rejection_hint, shown,
        try_read_payload_file, typed_text, write_payload_file,
    };
    use std::path::{Path, PathBuf};
    use mdp::pairing::Ceremony;

    /// A ceremony to give text to, a peer's ceremony, and that peer's
    /// payload text, which the first accepts. The peer is kept, its ceremony
    /// open, while its text is given (spec 01, "Ceremony"; review C51).
    fn ceremony_and_peer_text() -> (Ceremony, Ceremony, String) {
        let receiver = Ceremony::start_v1(0, &[]).unwrap();
        let peer = Ceremony::start_v1(0, &[]).unwrap();
        let text = peer.payload_text().unwrap();
        (receiver, peer, text)
    }

    /// What the receiving ceremony makes of one typed line, raw bytes and
    /// terminator included: `None` if the line is no text at all,
    /// otherwise whether it was accepted. A rejection leaves the ceremony
    /// open, under the same key: it still offers the payload it offered
    /// before (spec 01: "the endpoint may accept another payload under the
    /// same `e`"; review C61).
    fn typed(ceremony: &mut Ceremony, line: &[u8]) -> Option<Result<(), PairingError>> {
        let text = typed_text(line)?;
        let before = ceremony.payload_text();
        let result = ceremony.complete_text(&text).map(drop);
        if result.is_err() {
            assert!(ceremony.is_open(), "a rejected text ended the ceremony");
            assert_eq!(ceremony.payload_text(), before, "a rejected text changed the ceremony's key");
        }
        Some(result)
    }

    /// Whether [`typed`] rejected the line, for any reason. Spec 01 says
    /// what a receiver rejects, not with which reason, nor in which order
    /// it applies the text rule ("Encodings") and the payload rules
    /// ("Pairing payload") to text that breaks more than one (the core
    /// refuses text longer than the longest payload's before decoding it;
    /// review C48). A rejection is what the spec requires; [`typed`] has
    /// already checked that the ceremony stayed open.
    fn rejected(result: &Option<Result<(), PairingError>>) -> bool {
        matches!(result, Some(Err(PairingError::Rejected(_))))
    }

    /// Spec 01, "Encodings", and check 8: typed text is taken exactly.
    /// Leading, trailing and internal whitespace, padding and characters
    /// outside the alphabet are rejected, and the ceremony stays open
    /// (check 10); the `\n` or `\r\n` that ends a typed line is not part
    /// of the text.
    #[test]
    fn typed_pairing_text_is_taken_exactly() {
        let (mut ceremony, peer, text) = ceremony_and_peer_text();
        let half = text.len() / 2;
        let bad = [
            format!(" {text}\n"),
            format!("{text} \n"),
            format!("{text} \r\n"),
            format!("\t{text}\n"),
            format!("{text}\t\n"),
            format!("{} {}\n", &text[..half], &text[half..]),
            format!("{}\t{}\n", &text[..half], &text[half..]),
            format!("{}\u{a0}{}\n", &text[..half], &text[half..]),
            // A carriage return that is not part of the terminator.
            format!("{text}\r\r\n"),
            format!("{text}\r"),
            format!("{text}=\n"),
            format!("{text}==\n"),
            format!("{}.{}\n", &text[..half], &text[half..]),
            format!("{}+{}\n", &text[..half], &text[half..]),
        ];
        for line in &bad {
            assert!(rejected(&typed(&mut ceremony, line.as_bytes())), "{line:?}");
        }
        // Bytes that are not UTF-8 are characters outside the alphabet.
        let mut not_utf8 = text.as_bytes().to_vec();
        not_utf8.insert(half, 0xff);
        assert!(rejected(&typed(&mut ceremony, &not_utf8)));
        // An empty line gives no text: nothing to accept or reject.
        for empty in [&b"\n"[..], b"\r\n", b""] {
            assert_eq!(typed(&mut ceremony, empty), None, "{empty:?}");
        }
        // A line of only whitespace is text, and is rejected.
        assert!(rejected(&typed(&mut ceremony, b" \n")));
        // The exact text, entered with either terminator or none.
        for ending in ["\n", "\r\n", ""] {
            let (mut ceremony, peer, text) = ceremony_and_peer_text();
            assert!(peer.is_open());
            assert_eq!(typed(&mut ceremony, format!("{text}{ending}").as_bytes()), Some(Ok(())), "{ending:?}");
        }
        // And after all the rejections above, the same ceremony accepts it,
        // from the peer's ceremony, still open.
        assert!(peer.is_open());
        assert_eq!(typed(&mut ceremony, format!("{text}\r\n").as_bytes()), Some(Ok(())));
    }

    /// Spec 01, "Pairing payload", computed here from the bytes alone and
    /// not by the core: "A payload is at least 36 bytes. Let `L` be the
    /// 2-byte length field at offset 34. A receiver MUST reject the payload
    /// unless `L` is at most 64 and the payload is exactly `36 + L` bytes."
    /// `len16` is big-endian (spec 00).
    fn breaks_the_length_rule(payload: &[u8]) -> bool {
        payload.len() < 36 || {
            let length = usize::from(u16::from_be_bytes([payload[34], payload[35]]));
            length > 64 || payload.len() != 36 + length
        }
    }

    /// A payload file holds the payload bytes and nothing else (spec 01,
    /// "Encodings", File or cable; spec 06, "A pairing payload on a file"):
    /// `write_payload_file` writes exactly the bytes and leaves no
    /// temporary file; `read_payload_file` gives back the whole content
    /// unchanged. The exact bytes are accepted; the bytes with a byte
    /// added, or the text form, are rejected and the ceremony stays open.
    #[test]
    fn a_payload_file_holds_the_payload_bytes_and_nothing_else() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-payload-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ceremony = Ceremony::start_v1(0, &[]).unwrap();
        // The files below must be rejected, each by spec 01's length rule,
        // which the test checks itself: a byte string put inside or before
        // the payload moves bytes of `E` into the length field, and for some
        // keys that makes another valid payload (review C43). A peer whose
        // payload would give one is not used; another is drawn.
        let (peer, bytes, rejected) = loop {
            let peer = Ceremony::start_v1(0, &[]).unwrap();
            let (bytes, text) = (peer.payload().unwrap().to_vec(), peer.payload_text().unwrap());
            let mut rejected = Vec::new();
            for ending in [&b"\n"[..], b"\r\n", b" ", b"\0"] {
                rejected.push([&bytes[..], ending].concat());
            }
            // Bytes before the payload, or inside it, are part of the file
            // too (spec 06: "the payload is the whole content of the file";
            // review C42): a reader that dropped them would give the valid
            // payload.
            let half = bytes.len() / 2;
            for extra in [&b"\n"[..], b"\r\n", b" ", b"\xef\xbb\xbf", b"\0"] {
                rejected.push([extra, &bytes[..]].concat());
                rejected.push([&bytes[..half], extra, &bytes[half..]].concat());
            }
            rejected.push(text.as_bytes().to_vec());
            rejected.push(format!("{text}\n").into_bytes());
            if rejected.iter().all(|content| breaks_the_length_rule(content)) {
                break (peer, bytes, rejected);
            }
        };
        // The rule as checked here passes the payload itself.
        assert!(!breaks_the_length_rule(&bytes));

        let path = dir.join("peer.payload");
        write_payload_file(&path, &bytes).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(names, ["peer.payload"], "a temporary file was left behind");
        // Written again over an existing file: replaced whole.
        write_payload_file(&path, &bytes).unwrap();
        assert_eq!(read_payload_file(&path).as_deref(), Some(&bytes[..]));
        // No file gives nothing yet; an empty file is a payload of no
        // bytes, which the ceremony rejects (spec 01 check 7). It has no
        // field but its length, so the one rule it can break, "A payload is
        // at least 36 bytes", is the reason whatever order the checks run
        // in.
        assert_eq!(read_payload_file(&dir.join("absent")), None);
        std::fs::write(dir.join("empty"), b"").unwrap();
        assert_eq!(read_payload_file(&dir.join("empty")), Some(Vec::new()));
        assert_eq!(ceremony.complete(&[]).err(), Some(PairingError::Rejected(Reject::Length)));

        for content in &rejected {
            let added = dir.join("added.payload");
            std::fs::write(&added, content).unwrap();
            let read = read_payload_file(&added).unwrap();
            assert_eq!(&read, content);
            let error = ceremony.complete(&read).err();
            assert!(matches!(error, Some(PairingError::Rejected(_))), "{content:?}: {error:?}");
            assert!(ceremony.is_open(), "a rejected file ended the ceremony");
        }
        // A file longer than any payload is read only as far as needed,
        // and rejected. Its zeros break more than one of spec 01's rules
        // (the length, `version_max` 0, an all-zero `K`), and spec 01 does
        // not say which a receiver applies first: any rejection will do.
        std::fs::write(dir.join("long"), vec![0u8; 4096]).unwrap();
        let long = read_payload_file(&dir.join("long")).unwrap();
        assert_eq!(long.len() as u64, super::PAYLOAD_FILE_READ);
        let error = ceremony.complete(&long).err();
        assert!(matches!(error, Some(PairingError::Rejected(_))), "{error:?}");
        assert!(ceremony.is_open(), "a rejected file ended the ceremony");

        // The peer's ceremony is still open as its payload is given (spec
        // 01, "Ceremony"; review C51).
        assert!(peer.is_open());
        assert!(ceremony.complete(&read_payload_file(&path).unwrap()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Spec 06, "A pairing payload on a file": "It ends where the file
    /// ends." A file holding a valid payload cut short, at every length from
    /// 1 byte to one byte under the whole, is read as exactly the bytes it
    /// holds and rejected, and the ceremony stays open; the whole file then
    /// pairs (spec 01 check 7, "a truncated payload"). A reader that filled
    /// a short read up to the length the payload declares would hand over
    /// the valid payload (review C46): the payloads here have hints, the
    /// longest there are ending in a zero byte or in another byte, and short
    /// ones ending in a zero byte. Each cut breaks spec 01's length rule by
    /// construction (under 36 bytes, or `L` still the whole payload's), which
    /// the test checks itself, and no other rule: every byte it holds is the
    /// valid payload's, in its place. So the reason is the length whatever
    /// order a receiver's checks run in ("A receiver MUST reject the payload
    /// unless `L` is at most 64 and the payload is exactly `36 + L` bytes").
    #[test]
    fn a_payload_file_cut_short_is_rejected_at_every_length() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-cut-payload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cut.payload");
        for hints in [&[0u8; 64][..], &[7; 64], &[5, 0]] {
            // Each payload is given to one ceremony only.
            let mut ceremony = Ceremony::start_v1(0, &[]).unwrap();
            let peer = Ceremony::start_v1(0, hints).unwrap();
            let bytes = peer.payload().unwrap().to_vec();
            assert_eq!((bytes.len(), bytes.last()), (36 + hints.len(), hints.last()));
            assert!(!breaks_the_length_rule(&bytes));
            for cut in 1..bytes.len() {
                let content = &bytes[..cut];
                assert!(breaks_the_length_rule(content), "{cut}");
                std::fs::write(&path, content).unwrap();
                let read = read_payload_file(&path).unwrap();
                assert_eq!(read, content, "{cut} of {hints:?}");
                assert_eq!(ceremony.complete(&read).err(), Some(PairingError::Rejected(Reject::Length)), "{cut} of {hints:?}");
                assert!(ceremony.is_open(), "{cut}: a rejected file ended the ceremony");
            }
            std::fs::write(&path, &bytes).unwrap();
            assert!(ceremony.complete(&read_payload_file(&path).unwrap()).is_ok(), "{hints:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a regular file is read as a payload file: a device, a directory
    /// or (on Unix) a FIFO is not a completed file, and opening a FIFO with
    /// no writer would wait without end (review C6). Such a path is no
    /// payload yet, as an absent file is, and the wait for one stays
    /// bounded.
    #[test]
    fn only_a_regular_file_is_read_as_a_payload_file() {
        let device = std::path::Path::new(if cfg!(windows) { "NUL" } else { "/dev/null" });
        assert!(std::fs::File::open(device).is_ok(), "the device opens");
        assert_eq!(read_payload_file(device), None);
        assert_eq!(read_payload_file(&std::env::temp_dir()), None);
    }

    /// A payload file that holds the text form is rejected with words that
    /// say so; payload bytes are not called text.
    #[test]
    fn a_payload_file_of_text_is_rejected_with_a_reason() {
        let peer = Ceremony::start_v1(0, &[]).unwrap();
        let (bytes, text) = (peer.payload().unwrap().to_vec(), peer.payload_text().unwrap());
        let length = PairingError::Rejected(Reject::Length);
        assert!(file_rejection_hint(&length, text.as_bytes()).contains("holds text"));
        assert!(file_rejection_hint(&length, format!("{text}\r\n").as_bytes()).contains("holds text"));
        assert_eq!(file_rejection_hint(&length, &[&bytes[..], b"\n"].concat()), "");
        assert_eq!(file_rejection_hint(&PairingError::CeremonyEnded, text.as_bytes()), "");
    }

    /// The words added to a rejection name the cause where spec 01 names it.
    #[test]
    fn a_rejection_of_text_says_why() {
        let text = PairingError::Rejected(Reject::Text);
        assert!(rejection_hint(&text, "abc def").contains("space, tab or line break"));
        assert!(rejection_hint(&text, "abcdef\r").contains("space, tab or line break"));
        assert!(rejection_hint(&text, "abcdef==").contains("padding"));
        assert!(rejection_hint(&text, "abc+def").contains("not a letter, a digit"));
        assert!(rejection_hint(&text, "abcde").contains("missing, extra or changed"));
        // Other rejections carry their own reason, and nothing is added.
        assert_eq!(rejection_hint(&PairingError::Rejected(Reject::Length), "abc def"), "");
    }

    /// What a peer sends is printed with no control character in it.
    #[test]
    fn data_from_a_peer_is_printed_without_control_characters() {
        assert_eq!(printable(b"plain text, caf\xc3\xa9"), "plain text, caf\u{e9}");
        // An escape sequence that sets the window title, a line break that
        // would start a forged line, a C1 control and a bare carriage return.
        let hostile = b"a\x1b]0;owned\x07b\n[peer 2] forged\rc\xc2\x9b31m\x00\x7f";
        let shown = printable(hostile);
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        // Each is shown as the text of its escape, backslash and all.
        assert_eq!(shown, "a\\u{1b}]0;owned\\u{7}b\\u{a}[peer 2] forged\\u{d}c\\u{9b}31m\\u{0}\\u{7f}");
        // Bytes that are not UTF-8 become the replacement character.
        assert_eq!(printable(&[b'x', 0xff, b'y']), "x\u{fffd}y");
        // NEL, and the line and paragraph separators, which some line
        // readers take as the end of a line.
        assert_eq!(printable("a\u{85}b\u{2028}c\u{2029}d".as_bytes()), "a\\u{85}b\\u{2028}c\\u{2029}d");
    }

    /// A path or an argument the operator gave is printed as a peer's data
    /// is: a line break in it cannot start a line of its own (review C26).
    /// Each event line keeps a value given to it on its one line, in text
    /// and in JSON.
    #[test]
    fn what_the_operator_gave_is_printed_on_its_own_line() {
        let forged = "store\nevent: paired peer=2 side=lo\r\u{85}\u{2028}end";
        assert_eq!(shown(forged), "store\\u{a}event: paired peer=2 side=lo\\u{d}\\u{85}\\u{2028}end");
        assert_eq!(shown(std::path::Path::new(forged)), shown(forged));
        for json in [false, true] {
            let line = Out { json, start: std::time::Instant::now() }.line("x", &[("v", forged.to_string())]);
            assert!(!line.contains(['\n', '\r', '\u{85}', '\u{2028}']), "{line:?}");
        }
        let json = Out { json: true, start: std::time::Instant::now() }.line("x", &[("v", forged.to_string())]);
        assert!(json.ends_with(r#""v":"store\u000aevent: paired peer=2 side=lo\u000d\u0085\u2028end"}"#), "{json}");
    }

    /// The longest payload (`L` = 64, 100 bytes) with one byte more in its
    /// file is rejected: spec 01 check 7, "trailing bytes". Its hints, and so
    /// its last byte, are line feeds: the line feed that ends the payload is
    /// kept, one after it is not (spec 06, "It ends where the file ends";
    /// review C11). The valid payload is whole before the bytes added, so the
    /// length rule is the only one broken, and the reason whatever order the
    /// checks run in.
    #[test]
    fn the_longest_payload_and_one_byte_more_in_a_file_is_rejected() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-long-payload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut ceremony = Ceremony::start_v1(0, &[]).unwrap();
        let peer = Ceremony::start_v1(0, &[b'\n'; 64]).unwrap();
        let bytes = peer.payload().unwrap().to_vec();
        assert_eq!(bytes.len(), 100);
        assert_eq!(bytes.last(), Some(&b'\n'));
        let path = dir.join("long.payload");
        for extra in [&b"\n"[..], b"\0", b"\r\n"] {
            std::fs::write(&path, [&bytes[..], extra].concat()).unwrap();
            let read = read_payload_file(&path).unwrap();
            assert_eq!(ceremony.complete(&read).err(), Some(PairingError::Rejected(Reject::Length)), "{extra:?}");
            assert!(ceremony.is_open());
        }
        write_payload_file(&path, &bytes).unwrap();
        assert!(ceremony.complete(&read_payload_file(&path).unwrap()).is_ok());
        // v2 longest pairing payload text (`MAX_TEXT_LEN_V2 = 2226`) + `\r\n` + 1 byte.
        let v2_peer = Ceremony::start(0, &[b'\n'; 64]).unwrap();
        let v2_line = format!("{}\r\n", v2_peer.payload_text().unwrap());
        assert_eq!(super::TYPED_LINE_READ, v2_line.len() as u64 + 1);
        assert_eq!(super::PAYLOAD_FILE_READ, (super::MAX_PAYLOAD_V2 + 1) as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The payload file is replaced by a rename, never rewritten in place:
    /// another name for the old file still holds the old content.
    #[test]
    fn a_payload_file_is_replaced_not_rewritten_in_place() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-payload-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (other, path) = (dir.join("other"), dir.join("peer.payload"));
        std::fs::write(&other, b"old").unwrap();
        std::fs::hard_link(&other, &path).unwrap();
        write_payload_file(&path, b"new payload bytes").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new payload bytes");
        assert_eq!(std::fs::read(&other).unwrap(), b"old", "the file was rewritten in place");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The temporary file is created new, beside the payload file and under
    /// its own name: a file already at that name is not the demo's, and is
    /// neither truncated, written through nor removed. Here it is another
    /// name for the old payload file. The write fails and both names keep
    /// the old content (review R1).
    #[test]
    fn a_file_at_the_temporary_name_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-payload-taken-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peer.payload");
        let taken = dir.join(format!("peer.payload.{}.partial", std::process::id()));
        std::fs::write(&path, b"old").unwrap();
        std::fs::hard_link(&path, &taken).unwrap();
        assert!(write_payload_file(&path, b"new payload bytes").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(std::fs::read(&taken).unwrap(), b"old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Spec 01 check 8, through the typed path, with text that is
    /// otherwise right: a peer with one hint byte has a 37-byte payload,
    /// whose text leaves four unused bits in its last character. One of
    /// them set, or the text cut to an impossible length, is rejected; the
    /// canonical text is then accepted by the same ceremony.
    #[test]
    fn text_with_unused_bits_set_or_an_impossible_length_is_rejected() {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let peer = Ceremony::start_v1(0, &[1]).unwrap();
        assert_eq!(peer.payload().unwrap().len(), 37);
        let text = peer.payload_text().unwrap();
        let (head, last) = text.split_at(text.len() - 1);
        let index = ALPHABET.iter().position(|&c| c == last.as_bytes()[0]).unwrap();
        assert_eq!(index & 0b1111, 0, "the unused bits of the canonical text are zero");
        let set = format!("{head}{}\n", char::from(ALPHABET[index | 1]));
        let mut ceremony = Ceremony::start_v1(0, &[]).unwrap();
        assert!(rejected(&typed(&mut ceremony, set.as_bytes())));
        // 49 characters: one more than a multiple of four, which no
        // payload's text has.
        assert!(rejected(&typed(&mut ceremony, format!("{}\n", &text[..49]).as_bytes())));
        assert_eq!(typed(&mut ceremony, format!("{text}\n").as_bytes()), Some(Ok(())));
    }

    /// The base64url alphabet (RFC 4648, section 5), the test's own.
    const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    /// Spec 01, "Encodings", Text, decided here by the test itself and not
    /// by the core: the bytes `text` decodes to if it is unpadded base64url
    /// (every character in [`BASE64URL`], a length that some byte string
    /// encodes to, the unused bits of the last character zero), so that
    /// re-encoding them reproduces `text` exactly; otherwise `None`.
    fn canonical_base64url(text: &[u8]) -> Option<Vec<u8>> {
        if text.len() % 4 == 1 {
            return None;
        }
        let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
        for &c in text {
            bits = bits << 6 | BASE64URL.iter().position(|&a| a == c)? as u32;
            count += 6;
            if count >= 8 {
                count -= 8;
                bytes.push((bits >> count) as u8);
                bits &= (1 << count) - 1;
            }
        }
        (bits == 0).then_some(bytes)
    }

    /// Spec 01, "Encodings", Text, the whole rule, through the typed path:
    /// "A receiver MUST reject the text unless it decodes and re-encoding
    /// the decoded bytes reproduces the input exactly. That excludes `=`,
    /// whitespace, characters outside the alphabet and non-zero unused bits
    /// in the last character." For peers whose text leaves no unused bits
    /// (36 bytes), four (37 and 100 bytes) and two (38 bytes), each with its
    /// own receiving ceremony, the text is rejected and the ceremony stays
    /// open with: every byte value outside the base64url alphabet (all 192,
    /// `=`, whitespace, controls, `+`, `/` and every byte that is not ASCII
    /// among them) inserted at the start, in the middle, before the last
    /// character, or appended, or put in place of the first, a middle or the
    /// last character; each `-` written `+` and each `_` written `/`, the
    /// standard Base64 alphabet's characters in their places, one at a time
    /// and all at once (review C47: the length is unchanged, so only the
    /// alphabet rejects them); `=` padding, one, two, and as standard Base64
    /// would pad; each non-zero value of the unused bits of the last
    /// character; and the text cut to every shorter length, or with one more
    /// character. Every case is checked by the test itself to break the rule
    /// ([`canonical_base64url`]), or, where it is canonical text of other
    /// bytes, spec 01's length rule ([`breaks_the_length_rule`]). Each must
    /// be rejected, for any reason ([`rejected`]: spec 01 does not say
    /// whether text longer than any payload's is refused before or after
    /// decoding; review C48), and leave the ceremony open. Each is typed with
    /// `\r\n`, `\n` and no terminator, except where the terminator would make
    /// it a line ending (a text ending in `\r` then `\n` is the text and
    /// `\r\n`). The exact text is then accepted by the same ceremony.
    #[test]
    fn the_text_rule_of_spec_01_is_kept_whole() {
        let outside: Vec<u8> = (0..=255).filter(|b| !BASE64URL.contains(b)).collect();
        assert_eq!(outside.len(), 192);
        assert!(outside.contains(&b'=') && outside.contains(&b'+') && outside.contains(&b'/'));
        let mut longest = [7u8; mdp::pairing::MAX_HINTS];
        longest[..3].copy_from_slice(&[0xfb, 0xff, 0xff]);
        let peers: [(&[u8], usize); 4] = [(&[], 0), (&[0xfb], 4), (&[0xfb, 0xff], 2), (&longest, 4)];
        for (round, (hints, unused)) in peers.into_iter().enumerate() {
            let peer = Ceremony::start_v1(0, hints).unwrap();
            let (bytes, text) = (peer.payload().unwrap().to_vec(), peer.payload_text().unwrap());
            let text = text.as_bytes();
            assert_eq!(canonical_base64url(text).as_deref(), Some(&bytes[..]));
            assert!(!breaks_the_length_rule(&bytes));
            assert_eq!(text.len() * 6 - bytes.len() * 8, unused, "{hints:?}");
            // The hints start on a three-byte boundary: `fb` is `-` and
            // `fb ff` is `-_` in the text, by construction.
            if !hints.is_empty() {
                assert_eq!(text[48], b'-');
            }
            if hints.len() > 1 {
                assert_eq!(text[49], b'_');
            }
            let (half, last) = (text.len() / 2, text.len() - 1);
            let mut bad: Vec<Vec<u8>> = Vec::new();
            for &byte in &outside {
                for at in [0, half, last, text.len()] {
                    let mut line = text.to_vec();
                    line.insert(at, byte);
                    bad.push(line);
                }
                for at in [0, half, last] {
                    let mut line = text.to_vec();
                    line[at] = byte;
                    bad.push(line);
                }
            }
            let standard = |c: u8| match c {
                b'-' => b'+',
                b'_' => b'/',
                c => c,
            };
            for at in (0..text.len()).filter(|&at| standard(text[at]) != text[at]) {
                let mut line = text.to_vec();
                line[at] = standard(text[at]);
                bad.push(line);
            }
            if hints.len() > 1 {
                bad.push(text.iter().map(|&c| standard(c)).collect());
            }
            bad.push([text, b"="].concat());
            bad.push([text, b"=="].concat());
            if text.len() % 4 != 0 {
                bad.push([text, &b"=="[..4 - text.len() % 4]].concat());
            }
            let index = BASE64URL.iter().position(|&c| c == text[last]).unwrap();
            assert_eq!(index & ((1 << unused) - 1), 0, "the unused bits of the canonical text are zero");
            for bits in 1..1 << unused {
                let mut line = text.to_vec();
                line[last] = BASE64URL[index | bits];
                bad.push(line);
            }
            for cut in 1..text.len() {
                bad.push(text[..cut].to_vec());
            }
            bad.push([text, b"A"].concat());

            let mut ceremony = Ceremony::start_v1(0, &[]).unwrap();
            for content in &bad {
                assert_ne!(content, text);
                // Spec 01, as the test reads it, rejects each: text that is
                // not canonical by the text rule, canonical text of other
                // bytes by the length rule.
                if let Some(decoded) = canonical_base64url(content) {
                    assert!(breaks_the_length_rule(&decoded), "{content:?}");
                }
                for ending in [&b"\r\n"[..], b"\n", b""] {
                    if (ending == b"\n" && content.ends_with(b"\r")) || (ending.is_empty() && content.ends_with(b"\n")) {
                        continue;
                    }
                    let line = [&content[..], ending].concat();
                    let result = typed(&mut ceremony, &line);
                    assert!(rejected(&result), "{line:?}: {result:?}");
                }
            }
            let ending = ["\r\n", "\n", ""][round % 3];
            let line = [text, ending.as_bytes()].concat();
            assert_eq!(typed(&mut ceremony, &line), Some(Ok(())), "{line:?}");
        }
    }

    /// A write that fails leaves no temporary file behind.
    #[test]
    fn a_failed_payload_write_leaves_no_temporary_file() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-payload-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("taken");
        // A directory that is not empty stands where the file would go, so
        // the rename fails on every system.
        std::fs::create_dir_all(path.join("inside")).unwrap();
        assert!(write_payload_file(&path, b"payload").is_err());
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(names, ["taken"], "a temporary file was left behind");
        assert!(path.join("inside").is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The temporary file is made beside the payload file and nowhere else:
    /// a file in the system's temporary directory with the name a temporary
    /// would have there is not touched.
    #[test]
    fn the_temporary_file_is_made_beside_the_payload_file() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-payload-beside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let elsewhere = std::env::temp_dir().join(format!("beside.payload.{}.partial", std::process::id()));
        std::fs::write(&elsewhere, b"not the demo's").unwrap();
        write_payload_file(&dir.join("beside.payload"), b"payload").unwrap();
        assert_eq!(std::fs::read(dir.join("beside.payload")).unwrap(), b"payload");
        let untouched = std::fs::read(&elsewhere).ok();
        let _ = std::fs::remove_file(&elsewhere);
        assert_eq!(untouched.as_deref(), Some(&b"not the demo's"[..]), "a file outside the directory was used");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The lock probes (round 43): an open store's `lock` is seen as held,
    /// through another name of it too, and is free once the store is
    /// closed; a missing file is not created; a file and a hard link to it
    /// are one file, two files are not, and no lock is left behind. A probe
    /// that cannot answer says so, and is not taken for "not held" or "two
    /// files" (review C100): `a` held locked by another open file, and a
    /// `lock` that cannot be opened (Windows: held open with no sharing;
    /// Unix: no read permission, not run where this user reads it anyway).
    #[test]
    fn the_lock_probes_see_a_held_file_by_any_name_and_leave_no_lock() {
        let locked_elsewhere = |path: &Path| locked_elsewhere(path).unwrap();
        let one_file_by_lock = |a: &Path, b: &Path| one_file_by_lock(a, b).unwrap();
        let dir = std::env::temp_dir().join(format!("mdp-demo-lock-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = mdp::store::FileStore::open(dir.join("store")).unwrap();
        let lock = store.dir().join(STORE_LOCK);
        std::fs::hard_link(&lock, dir.join("lock-link")).unwrap();
        assert!(locked_elsewhere(&lock) && locked_elsewhere(&dir.join("lock-link")));
        drop(store);
        assert!(!locked_elsewhere(&lock) && !locked_elsewhere(&dir.join("lock-link")));
        assert!(!locked_elsewhere(&dir.join("absent")) && !dir.join("absent").exists());
        assert!(!locked_elsewhere(&dir));
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::write(&a, b"a").unwrap();
        std::fs::write(&b, b"b").unwrap();
        std::fs::hard_link(&a, dir.join("a-link")).unwrap();
        assert!(one_file_by_lock(&a, &dir.join("a-link")) && one_file_by_lock(&dir.join("a-link"), &a));
        assert!(!one_file_by_lock(&a, &b) && !one_file_by_lock(&dir.join("absent"), &a) && !one_file_by_lock(&a, &dir.join("absent")));
        // A distinct file held locked by another open file, shared or
        // exclusive, is not taken for `a` (review C94, the review's assertion and
        // its exclusive twin); `a` and its hard link are still one file
        // while `b` is held.
        for exclusive in [false, true] {
            let held = std::fs::File::open(&b).unwrap();
            if exclusive { held.lock().unwrap() } else { held.try_lock_shared().unwrap() }
            assert!(!one_file_by_lock(&a, &b), "exclusive: {exclusive}");
            assert!(one_file_by_lock(&a, &dir.join("a-link")), "exclusive: {exclusive}");
            drop(held);
        }
        // `a` held locked exclusively by another open file: no shared lock
        // can be taken on it, so nothing is shown, and that is an error.
        {
            let held = std::fs::File::open(&a).unwrap();
            held.lock().unwrap();
            assert!(super::one_file_by_lock(&a, &b).is_err());
        }
        // A `lock` that cannot be opened: an error, not "not held".
        let unopened = dir.join("unopened");
        std::fs::create_dir_all(&unopened).unwrap();
        std::fs::write(unopened.join(STORE_LOCK), b"").unwrap();
        #[cfg(windows)]
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().read(true).share_mode(0).open(unopened.join(STORE_LOCK)).unwrap()
        };
        #[cfg(unix)]
        std::fs::set_permissions(unopened.join(STORE_LOCK), std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        if std::fs::File::open(unopened.join(STORE_LOCK)).is_err() {
            assert!(super::locked_elsewhere(&unopened.join(STORE_LOCK)).is_err());
            assert!(super::one_file_by_lock(&a, &unopened.join(STORE_LOCK)).is_err());
        } else {
            eprintln!("not run: {} can be opened here all the same", unopened.join(STORE_LOCK).display());
        }
        #[cfg(windows)]
        drop(held);
        // Through this machine's administrative share (Windows), with inert
        // files, where this user may use the share: the store's `lock` held,
        // `a` and its share path one file, `b` another (round 43's probes,
        // which the demo no longer reaches through a share: round 44 refuses
        // a share first).
        #[cfg(windows)]
        match through_share(&dir).filter(|shared| shared.join("a").is_file()) {
            Some(shared) => {
                let store = mdp::store::FileStore::open(dir.join("store")).unwrap();
                assert!(locked_elsewhere(&shared.join("store").join(STORE_LOCK)));
                drop(store);
                assert!(!locked_elsewhere(&shared.join("store").join(STORE_LOCK)));
                assert!(one_file_by_lock(&a, &shared.join("a")) && one_file_by_lock(&shared.join("a"), &a));
                assert!(!one_file_by_lock(&a, &shared.join("b")));
            }
            None => eprintln!("not run: no administrative share of {} here", dir.display()),
        }
        for path in [&a, &b] {
            let file = std::fs::File::open(path).unwrap();
            assert!(file.try_lock().is_ok(), "a lock was left on {}", path.display());
        }
        #[cfg(unix)]
        std::fs::set_permissions(unopened.join(STORE_LOCK), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review C100: the walk of the directories under the endpoint's that
    /// cannot list one of them is an error, not "not under it", so the
    /// guards refuse (Unix; not run where this user lists it anyway); with
    /// every directory listed it answers as before.
    #[cfg(unix)]
    #[test]
    fn a_walk_that_cannot_see_every_directory_is_no_answer() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mdp-demo-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = dir.join("store");
        std::fs::create_dir_all(store.join("hidden").join("exchange")).unwrap();
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        let named = dir.join("elsewhere").join("own.payload");
        assert!(!super::under_by_identity(&named, &store).unwrap());
        assert!(super::under_by_identity(&store.join("hidden").join("exchange").join("x"), &store).unwrap());
        // Searchable, not listable.
        std::fs::set_permissions(store.join("hidden"), std::fs::Permissions::from_mode(0o100)).unwrap();
        if std::fs::read_dir(store.join("hidden")).is_err() {
            assert!(super::under_by_identity(&named, &store).is_err());
            assert!(matches!(super::in_storage(&named, &named, &store), Some(super::Storage::Unverified(_))));
        } else {
            eprintln!("not run: {} can be listed here all the same", store.join("hidden").display());
        }
        std::fs::set_permissions(store.join("hidden"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `path` (absolute, on a drive) through this machine's administrative
    /// share of its drive: `C:\x` as `\\localhost\C$\x`.
    #[cfg(windows)]
    fn through_share(path: &Path) -> Option<PathBuf> {
        let (drive, rest) = path.to_str()?.split_once(":\\")?;
        Some(PathBuf::from(format!(r"\\localhost\{drive}$\{rest}")))
    }

    /// Review C92, C101: what [`on_a_network`] calls a network. On Windows a
    /// path that names a share, in each form; this machine's own paths,
    /// relative, absolute and verbatim, are not. On Linux this system's own
    /// temporary directory and `/dev/shm` where it is a tmpfs (looked up in
    /// the mount table, not assumed) are not, and neither is a path spelled
    /// as a share is on Windows. On other Unix systems nothing is (the
    /// recorded limit).
    #[test]
    fn a_path_on_a_network_share_is_told_where_the_system_shows_it() {
        #[cfg(windows)]
        {
            for shared in [r"\\server\share\x", r"\\localhost\C$\x", r"\\?\UNC\server\share\x", r"\\?\UNC\localhost\C$\x"] {
                assert!(on_a_network(Path::new(shared)).unwrap(), "{shared}");
            }
            let here = std::env::current_dir().unwrap();
            let verbatim = PathBuf::from(format!(r"\\?\{}", here.join("x").display()));
            for local in [here.join("x"), PathBuf::from("x"), PathBuf::from("."), verbatim] {
                assert!(!on_a_network(&local).unwrap(), "{}", local.display());
            }
        }
        #[cfg(unix)]
        {
            let temporary = std::env::temp_dir();
            for path in [PathBuf::from("//server/share/x"), temporary.join("x"), temporary.join("absent").join("x")] {
                assert!(!on_a_network(&path).unwrap(), "{}", path.display());
            }
        }
        #[cfg(target_os = "linux")]
        {
            let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            if table.lines().any(|line| line.split(' ').nth(4) == Some("/dev/shm") && line.contains(" - tmpfs ")) {
                assert!(!on_a_network(Path::new("/dev/shm/x")).unwrap());
            } else {
                eprintln!("not run: /dev/shm is not a tmpfs here");
            }
        }
    }

    /// Review C101: the mount table, as `/proc/self/mountinfo` writes it,
    /// recorded text. The mount that holds a path is the one with the
    /// longest mount point the path begins with, by whole components (a
    /// sibling whose name begins with a network mount's is not on it), the
    /// later of two on one point; its type decides, and for FUSE its source.
    /// Local: ext4, tmpfs, overlay, a local FUSE mount, a local mount inside a
    /// network one. Network: each type the demo names, and a FUSE mount from
    /// a URL or `host:path`. An escaped mount point (`\040` for a space) is
    /// read back. A line without its fields, or a table with no mount that
    /// holds the path, is an error.
    #[test]
    fn the_mount_table_tells_a_network_file_system() {
        let table = br"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /dev/shm rw,nosuid,nodev shared:2 - tmpfs tmpfs rw
24 22 0:40 / /mnt/nfs rw,relatime shared:3 - nfs4 server:/export rw,vers=4.2
25 24 8:2 / /mnt/nfs/inner rw,relatime shared:4 - ext4 /dev/sdb1 rw
26 22 0:41 / /mnt/ssh rw - fuse.sshfs user@host:/home rw
27 22 0:42 / /mnt/rclone rw - fuse.rclone remote: rw
28 22 0:43 / /mnt/web rw - fuse https://example.net/dav rw
29 22 0:44 / /mnt/lxc rw - fuse.lxcfs lxcfs rw
30 22 0:45 / /mnt/with\040space rw - cifs //server/share rw
31 22 0:46 / /mnt/over rw - ext4 /dev/sdc1 rw
32 22 0:47 / /mnt/over rw - nfs server:/over rw
33 22 0:48 / /work rw,noatime - 9p D:\134 rw,aname=drvfs
34 22 0:49 / /var/lib/docker rw - overlay overlay rw,lowerdir=/a:/b
";
        let cases: [(&str, bool); 15] = [
            ("/home/user/x", false),
            ("/dev/shm/x", false),
            ("/mnt/nfs/x", true),
            ("/mnt/nfs", true),
            ("/mnt/nfsx/y", false),
            ("/mnt/nfs/inner/x", false),
            ("/mnt/ssh/x", true),
            ("/mnt/rclone/x", true),
            ("/mnt/web/x", true),
            ("/mnt/lxc/x", false),
            ("/mnt/with space/x", true),
            ("/mnt/with/x", false),
            ("/mnt/over/x", true),
            ("/work/x", true),
            ("/var/lib/docker/x", false),
        ];
        for (path, network) in cases {
            assert_eq!(super::mounted_from_a_network(table, Path::new(path)).unwrap(), network, "{path}");
        }
        for kind in ["nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "afs", "ceph", "glusterfs", "lustre", "fuse.sshfs", "davfs", "ncpfs", "coda"] {
            assert!(super::network_file_system(kind.as_bytes(), b"/dev/x"), "{kind}");
        }
        for (kind, source) in [("ext4", "/dev/sda1"), ("tmpfs", "tmpfs"), ("overlay", "overlay"), ("fuse", "/dev/fuse"), ("fuse.lxcfs", "lxcfs"), ("fuseblk", "/dev/sdb1"), ("btrfs", "server:/x")] {
            assert!(!super::network_file_system(kind.as_bytes(), source.as_bytes()), "{kind} {source}");
        }
        assert!(super::network_file_system(b"fuse.anything", b"host:/x") && super::network_file_system(b"fuse", b"sftp://host/x"));
        assert!(!super::network_file_system(b"fuse.anything", b"/x:y") && !super::network_file_system(b"fuse.anything", b":x"));
        assert_eq!(super::unescaped(br"a\040b\134c\011\0"), b"a b\\c\t\\0");
        for broken in [&b"22 1 8:1 / / rw shared:1 ext4 /dev/sda1 rw\n"[..], b"22 1 8:1 / / - ext4 /dev/sda1 rw\n", b"22 1 8:1 / / rw -\n", b"22 1 8:1 / x rw - ext4 /dev/sda1 rw\n"] {
            assert!(super::mounted_from_a_network(broken, Path::new("/x")).is_err(), "{}", String::from_utf8_lossy(broken));
        }
        assert!(super::mounted_from_a_network(b"", Path::new("/x")).is_err());
        assert!(super::mounted_from_a_network(b"24 1 0:40 / /mnt/nfs rw - nfs4 server:/export rw\n", Path::new("/home/x")).is_err());
    }

    /// Review C98, C101: the one guard sits in the reader and the writer of
    /// payload files themselves, so neither reads or writes a payload file
    /// on a network, whatever called it: a completed file there is not read,
    /// and the refusal is told as such; no file (not even the temporary) is
    /// made there. On Windows through this machine's administrative share
    /// (run where it can be used, so that without the guard the read and
    /// the write would go through); on Linux in the directory
    /// `MDP_TEST_NETWORK_DIR` names, which a harness mounts from the network
    /// (run where it is given). The same files by local paths are read and
    /// written. And a path that cannot be shown local is refused: on Windows
    /// a drive letter that is not there, on Linux a path under a directory
    /// this user cannot pass through.
    #[test]
    fn a_payload_file_on_a_network_is_neither_read_nor_written() {
        let dir = std::env::temp_dir().join(format!("mdp-demo-network-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(windows)]
        let remote = through_share(&dir).filter(|shared| shared.is_dir()).map(|shared| (shared, dir.clone()));
        #[cfg(target_os = "linux")]
        let remote = std::env::var_os("MDP_TEST_NETWORK_DIR").map(|net| {
            let net = PathBuf::from(net).join(format!("guard-{}", std::process::id()));
            std::fs::create_dir_all(&net).unwrap();
            (net.clone(), net)
        });
        #[cfg(not(any(windows, target_os = "linux")))]
        let remote: Option<(PathBuf, PathBuf)> = None;
        match remote {
            Some((remote, local)) => {
                std::fs::write(local.join("peer"), b"inert bytes").unwrap();
                let read = try_read_payload_file(&remote.join("peer"));
                assert!(read.as_ref().is_err_and(super::refused_as_on_a_network), "{read:?}");
                assert_eq!(read_payload_file(&remote.join("peer")), None);
                let written = write_payload_file(&remote.join("out"), b"payload");
                assert!(written.as_ref().is_err_and(super::refused_as_on_a_network), "{written:?}");
                let mut names: Vec<_> = std::fs::read_dir(&local).unwrap().map(|entry| entry.unwrap().file_name()).collect();
                names.sort();
                assert_eq!(names, ["peer"], "a file was made on the network");
                assert_eq!(std::fs::read(local.join("peer")).unwrap(), b"inert bytes");
                if local != dir {
                    let _ = std::fs::remove_dir_all(&local);
                }
            }
            None => eprintln!("not run: no network directory here (Windows: the administrative share; Linux: MDP_TEST_NETWORK_DIR)"),
        }
        // What cannot be shown not to be on a network is refused too, and
        // told as such (review C100, C101): on Windows a drive letter that is
        // not there; on Unix a path under a directory this user cannot pass
        // through (not run where this user passes all the same).
        #[cfg(windows)]
        let unshown = ('G'..='Z').map(|drive| PathBuf::from(format!(r"{drive}:\x\peer"))).find(|path| !path.ancestors().any(Path::exists));
        #[cfg(unix)]
        let unshown = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(dir.join("closed").join("inside")).unwrap();
            std::fs::set_permissions(dir.join("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
            Some(dir.join("closed").join("inside").join("peer")).filter(|path| std::fs::canonicalize(path.parent().unwrap()).is_err())
        };
        #[cfg(not(any(windows, unix)))]
        let unshown: Option<PathBuf> = None;
        match &unshown {
            Some(path) if cfg!(any(windows, target_os = "linux", target_os = "android")) => {
                let refused = super::not_on_a_network(path, false);
                assert!(refused.as_ref().is_err_and(super::refused_as_on_a_network), "{}: {refused:?}", path.display());
                let written = write_payload_file(path, b"payload");
                assert!(written.as_ref().is_err_and(super::refused_as_on_a_network), "{}: {written:?}", path.display());
            }
            _ => eprintln!("not run: no path here that cannot be shown local"),
        }
        #[cfg(unix)]
        std::fs::set_permissions(dir.join("closed"), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("peer"), b"inert bytes").unwrap();
        assert_eq!(try_read_payload_file(&dir.join("peer")).unwrap().as_deref(), Some(&b"inert bytes"[..]));
        write_payload_file(&dir.join("out"), b"payload").unwrap();
        assert_eq!(std::fs::read(dir.join("out")).unwrap(), b"payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review C97: a `--payload-in` file read before this side's payload is
    /// published is what is paired with; the file is not read again. Only
    /// with nothing read early is the wait asked, and its error is passed on.
    #[test]
    fn a_payload_file_read_early_is_not_read_again() {
        assert_eq!(first_payload::<()>(Some(vec![1]), || panic!("reread a completed input")), Ok(Some(vec![1])));
        assert_eq!(first_payload::<()>(None, || Ok(Some(vec![2]))), Ok(Some(vec![2])));
        assert_eq!(first_payload::<()>(None, || Ok(None)), Ok(None));
        assert_eq!(first_payload(None, || Err(3)), Err(3));
    }
}
