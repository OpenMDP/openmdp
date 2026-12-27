//! Reference implementation of MDP, the Mutual Datagram Protocol.
//!
//! Each module implements one file in `spec/` and nothing beyond it.
//!
//! | Module | Spec |
//! | --- | --- |
//! | `kdf` (internal) | 00, conventions |
//! | [`pairing`] | 01, pairing |
//! | [`handshake`] | 02, handshake; owns one pair's record, chains and sessions |
//! | [`datagram`] | 03, datagram and wire tags |
//! | [`address`] | 04, addresses and mobility: the address format, candidates, the send limit, validation |
//! | [`endpoint`] | The endpoint: many pairs behind one tag table (03), sending and receiving under 02 to 04, introductions (07), storage |
//! | [`introduction`] | 07, introduction: messages, derivation and code, the introducer's and an introduced endpoint's state |
//! | [`rendezvous`] | 05, rendezvous, relay and holding: the tag, the messages, the meet waits, a holder's registrations and held items |
//! | [`udp`] | 06, bearers: the UDP rules |
//! | [`file`](mod@file) | 06, bearers: the reference reader and writer of the file bearer (the endpoint's side is byte strings: [`endpoint::Endpoint::send_file`], [`endpoint::Endpoint::receive_file`]) |
//! | `clock` (Android and Linux) | No spec file: timer readings that do and do not count suspended time, for the caller |
//! | [`store`] | No spec file: pair storage in files, and what it does and does not give of spec 03's platform requirements |
//!
//! [`udp`], [`file`](mod@file) and [`store`] perform I/O and sit behind the `udp` feature,
//! which is on by default. Everything else is free of I/O and, but for
//! `clock`, of clocks; nothing in this crate calls `clock`.
//! The `mdp-demo` binary joins them into something two people can run.

// No unsafe code, except three calls on Unix. Two are in the file store:
// `libc::geteuid` in its owner check and `libc::flock` in its lock where the
// standard library does not take it. One is in `clock`, on Android and Linux
// only: `libc::clock_gettime`. None has a safe form there.
#![cfg_attr(not(unix), forbid(unsafe_code))]
#![cfg_attr(unix, deny(unsafe_code))]
#![warn(missing_docs)]

pub(crate) mod kdf;
pub mod address;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod clock;
pub mod datagram;
pub mod endpoint;
pub mod handshake;
pub mod introduction;
pub mod pairing;
pub mod rendezvous;
#[cfg(feature = "udp")]
pub mod file;
#[cfg(feature = "udp")]
pub mod lan;
#[cfg(feature = "udp")]
pub mod portmap;
#[cfg(feature = "udp")]
pub mod store;
#[cfg(feature = "udp")]
pub mod udp;
