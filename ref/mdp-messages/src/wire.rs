//! The bytes of spec 08: the body of a message, and the two datagrams.

use core::fmt;

/// The first byte of every datagram of this layer. Other application data
/// on the same pair must not begin with it.
pub const FORMAT: u8 = 0x02;
/// The most bytes of a body one part carries. Every part but the last
/// carries exactly this many.
pub const PART: usize = 1100;
/// The most parts of one message.
pub const PARTS_MAX: usize = 256;
/// The largest body: 281,600 bytes.
pub const BODY_MAX: usize = PART * PARTS_MAX;
/// The longest application name.
pub const NAME_MAX: usize = 64;

const KIND_PART: u8 = 0x01;
const KIND_RECEIPT: u8 = 0x02;
/// Bytes of a part before the piece of the body it carries.
pub const PART_HEADER: usize = 22;
const RECEIPT_HEADER: usize = 19;

/// The id of one message: 16 bytes from the system's random generator.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    /// Reads the 32 hexadecimal digits that [`fmt::Display`] writes.
    pub fn from_hex(text: &str) -> Option<Self> {
        let text = text.as_bytes();
        if text.len() != 32 {
            return None;
        }
        let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        let mut id = [0u8; 16];
        for (byte, pair) in id.iter_mut().zip(text.chunks_exact(2)) {
            *byte = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Some(Self(id))
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageId({self})")
    }
}

/// Whether `name` may be an application name: 1 to 64 bytes from `a-z`,
/// `0-9`, `.`, `-` and `_`.
pub fn is_name(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len())
        && name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
}

/// `name_length || name || data`, whatever its size. `None` if the name is
/// not one.
pub fn body(name: &str, data: &[u8]) -> Option<Vec<u8>> {
    if !is_name(name) {
        return None;
    }
    let mut body = Vec::with_capacity(1 + name.len() + data.len());
    body.push(name.len() as u8);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(data);
    Some(body)
}

/// The application name and the data of a body, or `None` if it is
/// malformed.
pub fn read_body(body: &[u8]) -> Option<(&str, &[u8])> {
    let (length, rest) = body.split_first()?;
    let (name, data) = rest.split_at_checked(usize::from(*length))?;
    let name = core::str::from_utf8(name).ok()?;
    is_name(name).then_some((name, data))
}

/// How many parts a body of `len` bytes makes.
pub fn parts_of(len: usize) -> usize {
    len.div_ceil(PART)
}

/// The datagram that carries part `part` of `body`. `None` if the body is
/// empty or too large, or has no such part.
pub fn part(id: &MessageId, body: &[u8], part: usize) -> Option<Vec<u8>> {
    let parts = parts_of(body.len());
    if parts > PARTS_MAX || part >= parts {
        return None;
    }
    let bytes = body.chunks(PART).nth(part)?;
    let mut out = Vec::with_capacity(PART_HEADER + bytes.len());
    out.extend_from_slice(&[FORMAT, KIND_PART]);
    out.extend_from_slice(&id.0);
    out.extend_from_slice(&(part as u16).to_be_bytes());
    out.extend_from_slice(&(parts as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    Some(out)
}

/// The datagram that carries a receipt.
pub fn receipt(id: &MessageId, status: Status<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECEIPT_HEADER + PARTS_MAX / 8);
    out.extend_from_slice(&[FORMAT, KIND_RECEIPT]);
    out.extend_from_slice(&id.0);
    match status {
        Status::Incomplete(bitmap) => {
            out.push(0);
            out.extend_from_slice(bitmap);
        }
        Status::Accepted => out.push(1),
        Status::Refused(reason) => out.extend_from_slice(&[2, reason]),
    }
    out
}

/// What a receipt says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status<'a> {
    /// Which parts have arrived. Whether its length and its unused bits are
    /// right is known only to the sender of the message
    /// ([`is_bitmap`]).
    Incomplete(&'a [u8]),
    /// The application took the message.
    Accepted,
    /// The message was refused, for this reason.
    Refused(u8),
}

/// A datagram of this layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datagram<'a> {
    /// A piece of a body.
    Part {
        /// The message.
        id: MessageId,
        /// Which part, from 0.
        part: usize,
        /// Of how many, 1 to [`PARTS_MAX`].
        parts: usize,
        /// The piece.
        bytes: &'a [u8],
    },
    /// The receiver's answer about one message.
    Receipt {
        /// The message.
        id: MessageId,
        /// The answer.
        status: Status<'a>,
    },
}

/// Reads a datagram of this layer. `None` if it breaks a rule of spec 08,
/// "Datagrams", that can be tested without the message it is about.
pub fn read(content: &[u8]) -> Option<Datagram<'_>> {
    let (head, rest) = content.split_at_checked(18)?;
    if head[0] != FORMAT {
        return None;
    }
    let id = MessageId(head[2..].try_into().ok()?);
    match head[1] {
        KIND_PART => {
            let (numbers, bytes) = rest.split_at_checked(4)?;
            let part = usize::from(u16::from_be_bytes([numbers[0], numbers[1]]));
            let parts = usize::from(u16::from_be_bytes([numbers[2], numbers[3]]));
            let whole = part + 1 < parts;
            let sized = if whole { bytes.len() == PART } else { (1..=PART).contains(&bytes.len()) };
            (parts <= PARTS_MAX && part < parts && sized).then_some(Datagram::Part { id, part, parts, bytes })
        }
        KIND_RECEIPT => {
            let (status, detail) = rest.split_first()?;
            let status = match (status, detail) {
                (0, bitmap) if (1..=PARTS_MAX / 8).contains(&bitmap.len()) => Status::Incomplete(bitmap),
                (1, []) => Status::Accepted,
                (2, [reason]) => Status::Refused(*reason),
                _ => return None,
            };
            Some(Datagram::Receipt { id, status })
        }
        _ => None,
    }
}

/// Whether `bitmap` can be that of a message of `parts` parts: its length
/// is right and its unused bits are 0.
pub fn is_bitmap(bitmap: &[u8], parts: usize) -> bool {
    bitmap.len() == parts.div_ceil(8) && (parts..bitmap.len() * 8).all(|i| bitmap[i / 8] >> (i % 8) & 1 == 0)
}
