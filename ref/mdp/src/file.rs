//! The reference reader and writer of spec 06's file bearer: the part of an
//! implementation that stands between the endpoint, which handles byte
//! strings only ([`crate::endpoint::Endpoint::send_file`],
//! [`crate::endpoint::Endpoint::receive_file`]), and a file system.
//!
//! - **One packet per file.** [`write`](fn@write) makes a new file whose whole
//!   content is the packet: no header, length, count, checksum, trailer or
//!   line ending. Several packets are several files.
//! - **No name.** The caller names every file. Nothing here assigns, reads
//!   or tests a name, a directory, an extension or a timestamp.
//! - **A reader never changes the medium.** [`read`](fn@read) opens the file for
//!   reading only, and reads at most 1201 bytes: enough to tell 1200 from
//!   more. It neither deletes, renames, moves nor marks a file.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::datagram::MAX_PACKET;

/// The most bytes [`read`](fn@read) takes from a file: one more than the largest
/// packet, so that a longer file is told apart without reading it.
pub const READ_LIMIT: usize = MAX_PACKET + 1;

/// The content of the file at `path`, or its first 1201 bytes if it is
/// longer, for [`crate::endpoint::Endpoint::receive_file`]: a file over 1200
/// bytes then opens nothing. The file is opened for reading only.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut content = Vec::with_capacity(READ_LIMIT);
    File::open(path)?.take(READ_LIMIT as u64).read_to_end(&mut content)?;
    Ok(content)
}

/// Stores `packet` as the whole content of a new file at `path`. An
/// existing file is never written over: the caller chooses another name.
/// The file is flushed and synced before this returns.
pub fn write(path: &Path, packet: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(packet)?;
    file.flush()?;
    file.sync_all()
}
