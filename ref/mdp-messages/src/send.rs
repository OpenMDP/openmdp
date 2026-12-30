//! Spec 08, "Sending", for one peer.

use core::time::Duration;
use std::collections::VecDeque;

use crate::link::LinkState;
use crate::storage::{StoredEnding, StoredOutgoing};
use crate::wire::{self, MessageId, PARTS_MAX};
use crate::{
    FIRST_WAIT, LONGEST_WAIT, OFFLINE_PARTS, OPEN_MAX, PART_CREDIT, QUIET_PROBE, REMEMBER, START_SPAN, UNFINISHED_MAX,
    WINDOW,
};

/// The span in which at most `WINDOW` parts are repeated, and the age at
/// which an unanswered part stops being outstanding.
const SPAN: Duration = Duration::from_secs(2);

/// A part as last sealed with no session.
#[derive(Clone, Copy)]
struct Sealed {
    counter: u64,
    at: Duration,
    /// How long after `at` it may be sealed again.
    wait: Duration,
}

#[derive(Clone, Copy, Default)]
struct Part {
    /// The latest receipt shows it.
    shown: bool,
    /// Some receipt has shown it.
    ever_shown: bool,
    /// When it was last sent in the current session.
    sent: Option<Duration>,
    outstanding: bool,
    sealed: Option<Sealed>,
}

pub(crate) struct Outgoing {
    pub(crate) id: MessageId,
    pub(crate) order: u64,
    pub(crate) body: Vec<u8>,
    parts: Vec<Part>,
    /// The wait, and when it last started. It runs from the first part sent
    /// in the current session.
    wait: Duration,
    waiting_since: Option<Duration>,
    /// When the first part went in the current session that no receipt for
    /// the message has followed.
    unanswered_since: Option<Duration>,
    /// Not before this: a datagram was not made.
    retry: Option<Duration>,
    /// It has sealed parts, and no receipt has come in this session: only
    /// its first part, and rule 3.
    gated: bool,
}

impl Outgoing {
    fn new(stored: StoredOutgoing) -> Self {
        let parts = vec![Part::default(); wire::parts_of(stored.body.len())];
        let StoredOutgoing { id, order, body } = stored;
        Self { id, order, body, parts, wait: FIRST_WAIT, waiting_since: None, unanswered_since: None, retry: None, gated: false }
    }

    /// The part rule 3 sends: the lowest the latest receipt does not show,
    /// or part 0.
    fn lowest(&self) -> usize {
        self.parts.iter().position(|p| !p.shown).unwrap_or(0)
    }

    fn may_try(&self, now: Duration) -> bool {
        self.retry.is_none_or(|at| at <= now)
    }

    fn due(&self) -> Option<Duration> {
        self.waiting_since.map(|since| since.saturating_add(self.wait))
    }
}

/// By which rule a part is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Rule 1 of "With a current session", or the one part a message with
    /// sealed parts begins with.
    Window,
    /// Rule 3: the wait ended with no receipt.
    Wait,
    /// Rule 4: the run is 32 or more.
    Quiet,
    /// "With no current session".
    Offline,
}

/// A part to send now.
#[derive(Clone, Copy)]
pub(crate) struct Pick {
    message: usize,
    part: usize,
    rule: Rule,
}

/// The messages to one peer.
#[derive(Default)]
pub(crate) struct Sender {
    /// Unfinished messages, in the order they were started.
    pub(crate) unfinished: VecDeque<Outgoing>,
    /// The last messages that ended, oldest first.
    pub(crate) endings: VecDeque<StoredEnding>,
    next_order: u64,
    session: Option<u64>,
    /// While the run is 32 or more: when the next part goes.
    quiet: Option<Duration>,
    /// When rule 1 last sent parts again, at most `WINDOW` of them.
    repeats: VecDeque<Duration>,
}

impl Sender {
    pub(crate) fn load(mut outgoing: Vec<StoredOutgoing>, endings: Vec<StoredEnding>) -> Self {
        outgoing.sort_by_key(|m| m.order);
        let orders = outgoing.iter().map(|m| m.order).chain(endings.iter().map(|e| e.order));
        let next_order = orders.max().map_or(0, |last| last.saturating_add(1));
        Self {
            unfinished: outgoing.into_iter().map(Outgoing::new).collect(),
            endings: endings.into(),
            next_order,
            ..Self::default()
        }
    }

    /// The place of the next message, if one may start now.
    pub(crate) fn may_start(&self) -> Result<u64, crate::SendError> {
        if self.unfinished.len() >= UNFINISHED_MAX {
            return Err(crate::SendError::TooMany);
        }
        if self.unfinished.front().is_some_and(|oldest| self.next_order - oldest.order > START_SPAN) {
            return Err(crate::SendError::OldestWaits);
        }
        Ok(self.next_order)
    }

    pub(crate) fn start(&mut self, message: StoredOutgoing) {
        self.next_order = message.order.saturating_add(1);
        self.unfinished.push_back(Outgoing::new(message));
    }

    pub(crate) fn find(&self, id: &MessageId) -> Option<&Outgoing> {
        self.unfinished.iter().find(|m| m.id == *id)
    }

    /// The message ended.
    pub(crate) fn end(&mut self, ending: StoredEnding) {
        self.unfinished.retain(|m| m.id != ending.id);
        self.endings.push_back(ending);
        while self.endings.len() > REMEMBER {
            self.endings.pop_front();
        }
    }

    /// Takes in an Incomplete receipt. One with a wrong bitmap, or for a
    /// message that is not unfinished, changes nothing.
    pub(crate) fn incomplete(&mut self, id: &MessageId, bitmap: &[u8], now: Duration) {
        let Some(m) = self.unfinished.iter_mut().find(|m| m.id == *id) else { return };
        if !wire::is_bitmap(bitmap, m.parts.len()) {
            return;
        }
        for (i, part) in m.parts.iter_mut().enumerate() {
            part.shown = bitmap[i / 8] >> (i % 8) & 1 == 1;
            if part.shown && !part.ever_shown {
                part.ever_shown = true;
                m.wait = FIRST_WAIT;
            }
            if part.shown || part.sent.is_some_and(|at| now.saturating_sub(at) >= SPAN) {
                part.outstanding = false;
            }
        }
        m.gated = false;
        m.unanswered_since = None;
        if m.waiting_since.is_some() {
            m.waiting_since = Some(now);
        }
    }

    /// Notes the session and the run before anything is chosen.
    pub(crate) fn observe(&mut self, link: LinkState, now: Duration) {
        if self.session != link.session {
            self.session = link.session;
            if link.session.is_some() {
                self.repeats.clear();
                for m in &mut self.unfinished {
                    for part in &mut m.parts {
                        part.sent = None;
                        part.outstanding = false;
                    }
                    m.gated = m.parts.iter().any(|p| p.sealed.is_some());
                    m.wait = FIRST_WAIT;
                    m.waiting_since = None;
                    m.unanswered_since = None;
                    m.retry = None;
                }
            }
        }
        if !self.is_quiet(link) {
            self.quiet = None;
        } else if self.quiet.is_none() {
            self.quiet = Some(now.saturating_add(QUIET_PROBE));
        }
        while self.repeats.front().is_some_and(|at| now.saturating_sub(*at) >= SPAN) {
            self.repeats.pop_front();
        }
    }

    pub(crate) fn is_quiet(&self, link: LinkState) -> bool {
        link.session.is_some() && link.run >= crate::QUIET_RUN
    }

    /// The next part to send now, if there is one.
    pub(crate) fn pick(&self, link: LinkState, now: Duration) -> Option<Pick> {
        if link.session.is_none() {
            return self.pick_offline(link, now);
        }
        if let Some(at) = self.quiet {
            let m = self.unfinished.front().filter(|_| at <= now)?;
            return Some(Pick { message: 0, part: m.lowest(), rule: Rule::Quiet });
        }
        let ready = || self.unfinished.iter().take(OPEN_MAX).enumerate().filter(|(_, m)| m.may_try(now));
        for (message, m) in ready() {
            if m.due().is_some_and(|at| at <= now) {
                return Some(Pick { message, part: m.lowest(), rule: Rule::Wait });
            }
        }
        if self.unfinished.iter().flat_map(|m| &m.parts).filter(|p| p.outstanding).count() >= WINDOW {
            return None;
        }
        for (message, m) in ready() {
            let part = if m.gated {
                m.waiting_since.is_none().then(|| m.lowest())
            } else {
                m.parts
                    .iter()
                    .position(|p| !p.shown && !p.outstanding && (p.sent.is_none() || self.repeats.len() < WINDOW))
            };
            if let Some(part) = part {
                return Some(Pick { message, part, rule: Rule::Window });
            }
        }
        None
    }

    fn pick_offline(&self, link: LinkState, now: Duration) -> Option<Pick> {
        if link.next_counter >= link.acknowledged.saturating_add(PART_CREDIT) {
            return None;
        }
        let parts = || {
            self.unfinished
                .iter()
                .enumerate()
                .filter(|(_, m)| m.parts.len() <= OFFLINE_PARTS && m.may_try(now))
                .flat_map(|(message, m)| m.parts.iter().enumerate().map(move |(part, p)| (message, part, p.sealed)))
        };
        let new = parts().find(|(.., sealed)| sealed.is_none()).map(|(message, part, _)| (message, part));
        let again = || {
            parts()
                .filter_map(|(message, part, sealed)| Some((sealed?, message, part)))
                .filter(|(s, ..)| link.acknowledged > s.counter && s.at.saturating_add(s.wait) <= now)
                .min_by_key(|(s, ..)| s.counter)
                .map(|(_, message, part)| (message, part))
        };
        let (message, part) = new.or_else(again)?;
        Some(Pick { message, part, rule: Rule::Offline })
    }

    /// For a pick made because no receipt came within the wait: since when
    /// the message has gone unanswered in the current session.
    pub(crate) fn overdue(&self, pick: Pick) -> Option<Duration> {
        self.unfinished.get(pick.message).filter(|_| pick.rule == Rule::Wait)?.unanswered_since
    }

    /// The datagram of a pick.
    pub(crate) fn datagram(&self, pick: Pick) -> Option<Vec<u8>> {
        let m = self.unfinished.get(pick.message)?;
        wire::part(&m.id, &m.body, pick.part)
    }

    /// What became of a pick offered to the endpoint in state `link`.
    pub(crate) fn offered(&mut self, pick: Pick, made: bool, link: LinkState, now: Duration) {
        if pick.rule == Rule::Quiet {
            self.quiet = Some(now.saturating_add(if made { QUIET_PROBE } else { FIRST_WAIT }));
        }
        if !made {
            // What refused this one refuses the others.
            for m in &mut self.unfinished {
                m.retry = Some(now.saturating_add(m.wait));
            }
            return;
        }
        let Some(m) = self.unfinished.get_mut(pick.message) else { return };
        let Some(part) = m.parts.get_mut(pick.part) else { return };
        if pick.rule == Rule::Offline {
            let wait = part.sealed.map_or(m.wait, |s| s.wait.saturating_mul(2).min(LONGEST_WAIT));
            part.sealed = Some(Sealed { counter: link.next_counter, at: now, wait });
            return;
        }
        let again = part.sent.replace(now).is_some();
        m.unanswered_since.get_or_insert(now);
        part.outstanding = true;
        if pick.rule == Rule::Wait {
            m.wait = m.wait.saturating_mul(2).min(LONGEST_WAIT);
            m.waiting_since = Some(now);
        } else if m.waiting_since.is_none() {
            m.waiting_since = Some(now);
        }
        if again && pick.rule == Rule::Window {
            self.repeats.push_back(now);
        }
    }

    /// When [`Self::pick`] can next give something because of time alone,
    /// after it has given nothing at `now`.
    pub(crate) fn next_timer(&self, link: LinkState, now: Duration) -> Option<Duration> {
        let mut times: Vec<Option<Duration>> = Vec::new();
        if link.session.is_some() {
            if self.quiet.is_some() {
                return self.quiet.filter(|_| !self.unfinished.is_empty());
            }
            for m in self.unfinished.iter().take(OPEN_MAX) {
                times.extend([m.due(), m.retry]);
            }
            if self.repeats.len() >= WINDOW {
                times.push(self.repeats.front().map(|at| at.saturating_add(SPAN)));
            }
        } else {
            for m in self.unfinished.iter().filter(|m| m.parts.len() <= OFFLINE_PARTS) {
                times.push(m.retry);
                let sealed = m.parts.iter().filter_map(|p| p.sealed).filter(|s| link.acknowledged > s.counter);
                times.push(sealed.map(|s| s.at.saturating_add(s.wait)).filter(|at| *at > now).min());
            }
        }
        times.into_iter().flatten().filter(|at| *at > now).min()
    }
}

const _: () = assert!(PARTS_MAX <= u16::MAX as usize);
