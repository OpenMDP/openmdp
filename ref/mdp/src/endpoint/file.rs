//! Spec 06, "A file": the file bearer, as byte strings (owner decision
//! D8-a). The endpoint never touches a file system: to write, it hands the
//! application one packet; to read, the application hands it the content
//! of a file. Where the bytes are stored, under what name, and whether a
//! file is deleted after it is read, are the application's (a reference
//! reader and writer are in [`crate::file`]).
//!
//! The file bearer is not addressed: a packet read from a file has no
//! source address, and a packet is handed over only at a request of the
//! application for that pair (rule 6).

use super::*;

/// Why a request for a file handed over nothing (spec 06, "Writing": the
/// endpoint tells the application which of the three it was, and the two
/// that are not about the protocol).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRefusal {
    /// The pair has a current session: application data goes in it, and a
    /// session datagram is not written to a file. Nothing was sealed and
    /// nothing was sent on the session. Offer again later: the session ends
    /// within its hour.
    CurrentSession,
    /// No sealed counter is available: for data, `n = a + W`; for an owed
    /// acknowledgement, none left in the upper window.
    NoCredit,
    /// A request for an owed acknowledgement, and the sealed debt is below
    /// `W / 2`: nothing is owed.
    NothingOwed,
    /// The data does not fit in one datagram.
    TooLong,
    /// No pair has this handle.
    UnknownPeer,
    /// The pair was stopped after a storage failure.
    Stopped,
}

impl fmt::Display for FileRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FileRefusal::CurrentSession => "the pair has a current session",
            FileRefusal::NoCredit => "no sealed credit",
            FileRefusal::NothingOwed => "no acknowledgement is owed",
            FileRefusal::TooLong => "the data does not fit in one datagram",
            FileRefusal::UnknownPeer => "no such pair",
            FileRefusal::Stopped => "the pair is stopped",
        })
    }
}

impl std::error::Error for FileRefusal {}

/// What reading a file did. Spec 06 rule 7: a file that does not open is
/// reported as nothing opened, whatever the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRead {
    /// The packet authenticated for a pair at the reading it was read, and
    /// was processed as any packet with no source address. One case does
    /// not reach its content: what fell due strictly before the reading
    /// (a challenge, a resend) is done first, and if that ended the
    /// session the packet opened in, that work stands and the content of
    /// the ended session is not acted on (no data, no event).
    Opened,
    /// Nothing opened, and nothing changed.
    NothingOpened,
}

impl<S: Storage> Endpoint<S> {
    /// Data, with a file (spec 06, "Writing"): with no current session, the
    /// data is sealed as any data offered with no session, within its data
    /// credit, padded as spec 06 says, and the packet is returned for the
    /// application to store as the whole content of one file. The same
    /// packet is also sent wherever specs 04 and 05 send that sealed
    /// datagram (the current address, a Deposit, a Forward); the offer can
    /// start a handshake, as any offer with no session can. The endpoint
    /// keeps no copy.
    ///
    /// Refused with [`FileRefusal::CurrentSession`] while the pair has a
    /// current session: nothing is sealed and nothing is sent on it.
    pub fn send_file(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Result<Vec<u8>, FileRefusal> {
        self.at(now);
        let Some(entry) = self.pairs.get(&peer) else { return Err(FileRefusal::UnknownPeer) };
        if entry.stopped {
            return Err(FileRefusal::Stopped);
        }
        if data.len() > MAX_CONTENT {
            return Err(FileRefusal::TooLong);
        }
        self.timers(peer, now);
        let result = self.file_data(peer, data, now);
        self.after(peer, now);
        result
    }

    fn file_data(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Result<Vec<u8>, FileRefusal> {
        if self.pairs.get(&peer).is_some_and(|e| e.pair.has_session()) {
            return Err(FileRefusal::CurrentSession);
        }
        // An offer of application data like any other: the data is sealed
        // first, and then the offer can start a handshake, whose message 1
        // uses a counter of its own and takes none of the data's credit
        // (spec 06, "Writing").
        self.want(peer, now);
        let made = self.seal_file(peer, data, now);
        self.start_handshake(peer, now);
        made
    }

    fn seal_file(&mut self, peer: PeerId, data: &[u8], now: Duration) -> Result<Vec<u8>, FileRefusal> {
        let size = sealed_size(TYPE_DATA, data.len());
        let routes = self.sealed_routes(peer, size);
        let Some(entry) = self.pairs.get_mut(&peer) else { return Err(FileRefusal::UnknownPeer) };
        if entry.stopped {
            return Err(FileRefusal::Stopped);
        }
        if entry.pair.has_session() {
            return Err(FileRefusal::CurrentSession);
        }
        if !entry.pair.can_seal_data() {
            return Err(FileRefusal::NoCredit);
        }
        let pending = match entry.pair.send(data, 0, now, false) {
            Ok(Sent::Sealed(pending)) => pending,
            _ => return Err(FileRefusal::NoCredit),
        };
        let packet = self.release(peer, pending).ok_or(FileRefusal::Stopped)?;
        self.send_routes(peer, &packet, routes, now);
        Ok(packet)
    }

    /// An owed acknowledgement, as a file (spec 06, "Writing"): if the
    /// sealed debt is `W / 2` or more and a counter is available, the bare
    /// acknowledgement owed is sealed and returned, whatever the session.
    /// Otherwise [`FileRefusal::NothingOwed`] or [`FileRefusal::NoCredit`].
    pub fn acknowledgement_file(&mut self, peer: PeerId, now: Duration) -> Result<Vec<u8>, FileRefusal> {
        self.at(now);
        let Some(entry) = self.pairs.get(&peer) else { return Err(FileRefusal::UnknownPeer) };
        if entry.stopped {
            return Err(FileRefusal::Stopped);
        }
        self.timers(peer, now);
        let result = (|| {
            let entry = self.pairs.get_mut(&peer).ok_or(FileRefusal::UnknownPeer)?;
            if !entry.pair.owes_sealed_acknowledgement() {
                return Err(FileRefusal::NothingOwed);
            }
            if !entry.pair.can_seal_control() {
                return Err(FileRefusal::NoCredit);
            }
            let pending = entry.pair.seal_owed_acknowledgement(now).map_err(|_| FileRefusal::NoCredit)?;
            self.release(peer, pending).ok_or(FileRefusal::Stopped)
        })();
        self.after(peer, now);
        result
    }

    /// The content of a file, handed over by the application (spec 06,
    /// "Reading"). It is taken as one packet: a content under 31 or over
    /// 1200 bytes opens nothing and changes nothing. A packet that opens is
    /// processed as any packet with no source address. Packets and events
    /// it causes wait as after [`Self::receive`].
    ///
    /// The endpoint keeps nothing of the bytes and never asks for a file to
    /// be changed or removed.
    pub fn receive_file(&mut self, content: &[u8], now: Duration) -> FileRead {
        if !(MIN_PACKET..=MAX_PACKET).contains(&content.len()) {
            return FileRead::NothingOpened;
        }
        if self.receive_with_inner(content, None, now) { FileRead::Opened } else { FileRead::NothingOpened }
    }
}
