//! What the agent and its screen-share helper (`helper`) say to each
//! other. The two are always the same program file, so there is no
//! version.
//!
//! ```text
//! agent                                    helper
//!   │ Share(restore token or none, files) ──▶│ CreateSession, SelectSources
//!   │◀─────────────── Asking(portal version) │ Start: a dialog may show
//!   │◀────────────── Approved(token or none) │ OpenPipeWireRemote
//!   │◀──────── Shared(streams) + descriptor ─│
//!   │      or, at any time, NotShared(why), and it ends
//!   │                   …                    │
//!   │◀───────────────────────── Ended(why) ──│ and it ends
//!   │ Close ────────────────────────────────▶│ closes the session, and ends
//! ```
//!
//! `Approved` is a message of its own so that the approval outlives
//! whatever goes wrong after it: the person has answered, and must not be
//! asked again because PipeWire failed.
//!
//! One packet of the socket pair is one message: a byte that says which,
//! then its fields, numbers little-endian, texts with their length first.
//! A packet is at most [`MAX_PACKET`] bytes and has to be exactly its
//! message. Either side treats anything else as the end of the
//! conversation. The agent takes nothing a helper says on trust: the
//! member can interfere with that process.
//!
//! Packets that carry a restore token are wiped once sent or read, and
//! `Debug` says only whether there is one.

use zeroize::Zeroizing;

use super::proto::{Stream, MAX_STREAMS};
use super::rules::PortalError;

/// The longest message.
pub const MAX_PACKET: usize = 1024;
/// The longest restore token: what the service keeps
/// (`faro_ipc::MAX_SCREEN_CAST_TOKEN`). Real ones have 36 characters.
pub const MAX_TOKEN: usize = 256;
/// The longest text of an error or path of a file, in bytes.
pub const MAX_TEXT: usize = 300;
/// The most files a portal is told by.
const MAX_FILES: usize = 2;

/// What the agent tells the helper.
#[derive(Clone, PartialEq, Eq)]
pub enum Order {
    /// Share the screen, restoring with this token if there is one. Said
    /// once, first.
    /// `portal`: the files the portal may run, or it isn't asked.
    Share {
        token: Option<String>,
        portal: Vec<String>,
    },
    /// End the share, and the helper.
    Close,
}

/// Why an open share ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The desktop closed the session.
    Desktop,
    /// The portal left the session bus.
    Portal,
}

impl std::fmt::Display for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            End::Desktop => "the desktop ended the share",
            End::Portal => "the portal left the bus",
        })
    }
}

/// What the helper tells the agent.
#[derive(Clone, PartialEq, Eq)]
pub enum News {
    /// `Start` is called: from here on a person may be looking at the
    /// desktop's dialog. `portal` is the version of the portal's
    /// interface.
    Asking { portal: u32 },
    /// The desktop shares the screen: the person agreed, or the token was
    /// good. `token` is the one for next time, if the desktop will
    /// remember.
    Approved { token: Option<String> },
    /// The share is open. The PipeWire connection comes with this packet.
    Shared { streams: Vec<Stream> },
    /// It is not. The last message.
    NotShared(PortalError),
    /// The share is over. The last message.
    Ended(End),
}

impl std::fmt::Debug for Order {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Order::Share { token, .. } => write!(f, "Share {{ token: {} }}", token.is_some()),
            Order::Close => f.write_str("Close"),
        }
    }
}

impl std::fmt::Debug for News {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            News::Asking { portal } => write!(f, "Asking {{ portal: {portal} }}"),
            News::Approved { token } => write!(f, "Approved {{ token: {} }}", token.is_some()),
            News::Shared { streams } => write!(f, "Shared {{ {streams:?} }}"),
            News::NotShared(e) => write!(f, "NotShared({e})"),
            News::Ended(e) => write!(f, "Ended({e})"),
        }
    }
}

/// `text` on one line, cut to [`MAX_TEXT`] bytes: it ends up in the
/// agent's log and in the capture's error.
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().map(|c| if c.is_control() { ' ' } else { c }) {
        if out.len() + c.len_utf8() > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    out
}

/// A packet being written. Made at its largest at once: one that grew
/// would leave copies of a token behind.
struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn new(kind: u8) -> Writer {
        let mut packet = Zeroizing::new(Vec::with_capacity(MAX_PACKET));
        packet.push(kind);
        Writer(packet)
    }

    fn text(&mut self, text: &str) {
        // Every text is far shorter than a length can say (`plain`,
        // `token`).
        let len = u16::try_from(text.len()).unwrap_or(0);
        self.0.extend_from_slice(&len.to_le_bytes());
        self.0.extend_from_slice(&text.as_bytes()[..len.into()]);
    }

    /// A token too long to keep is no token: the desktop asks again next
    /// time.
    fn token(&mut self, token: Option<&str>) {
        match token.filter(|t| t.len() <= MAX_TOKEN) {
            None => self.0.push(0),
            Some(t) => {
                self.0.push(1);
                self.text(t);
            }
        }
    }

    fn pair(&mut self, pair: Option<(i32, i32)>) {
        self.0.push(pair.is_some().into());
        let (a, b) = pair.unwrap_or_default();
        self.0.extend_from_slice(&a.to_le_bytes());
        self.0.extend_from_slice(&b.to_le_bytes());
    }
}

/// A packet being read. Every method gives `None` when it isn't what it
/// should be.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    fn flag(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    fn text(&mut self, max: usize) -> Option<&'a str> {
        let len = usize::from(self.array().map(u16::from_le_bytes)?);
        if len > max {
            return None;
        }
        std::str::from_utf8(self.take(len)?).ok()
    }

    fn token(&mut self) -> Option<Option<String>> {
        Some(match self.flag()? {
            false => None,
            true => Some(self.text(MAX_TOKEN)?.to_owned()).filter(|t| !t.is_empty()),
        })
    }

    fn pair(&mut self) -> Option<Option<(i32, i32)>> {
        let there = self.flag()?;
        let a = i32::from_le_bytes(self.array()?);
        let b = i32::from_le_bytes(self.array()?);
        Some(there.then_some((a, b)))
    }

    /// `value`, if nothing is left over.
    fn end<T>(self, value: T) -> Option<T> {
        self.0.is_empty().then_some(value)
    }
}

impl Order {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Order::Share { token, portal } => {
                let mut w = Writer::new(1);
                w.token(token.as_deref());
                for file in portal
                    .iter()
                    .filter(|f| f.len() <= MAX_TEXT)
                    .take(MAX_FILES)
                {
                    w.text(file);
                }
                w.0
            }
            Order::Close => Writer::new(2).0,
        }
    }

    pub fn decode(packet: &[u8]) -> Option<Order> {
        let mut f = Fields(packet);
        let order = match f.byte()? {
            1 => {
                let token = f.token()?;
                let mut portal = Vec::new();
                while !f.0.is_empty() {
                    portal.push(f.text(MAX_TEXT)?.to_owned());
                }
                Order::Share { token, portal }
            }
            2 => Order::Close,
            _ => return None,
        };
        f.end(order)
    }
}

impl News {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match self {
            News::Asking { portal } => {
                let mut w = Writer::new(1);
                w.0.extend_from_slice(&portal.to_le_bytes());
                w.0
            }
            News::Approved { token } => {
                let mut w = Writer::new(5);
                w.token(token.as_deref());
                w.0
            }
            News::Shared { streams } => {
                let mut w = Writer::new(2);
                // The agent reads no more than this many anyway.
                let streams = &streams[..streams.len().min(MAX_STREAMS)];
                w.0.push(streams.len() as u8);
                for s in streams {
                    w.0.extend_from_slice(&s.node.to_le_bytes());
                    w.pair(s.position);
                    w.pair(s.size);
                    w.0.push(s.source_type.is_some().into());
                    w.0.extend_from_slice(&s.source_type.unwrap_or_default().to_le_bytes());
                }
                w.0
            }
            News::NotShared(e) => {
                let mut w = Writer::new(3);
                let (kind, text) = match e {
                    PortalError::NoBus(t) => (1, t.as_str()),
                    PortalError::NoPortal(t) => (2, t.as_str()),
                    PortalError::Declined => (3, ""),
                    PortalError::Failed(t) => (4, t.as_str()),
                    PortalError::NoScreenCast(t) => (5, t.as_str()),
                };
                w.0.push(kind);
                w.text(&plain(text));
                w.0
            }
            News::Ended(e) => {
                let mut w = Writer::new(4);
                w.0.push(match e {
                    End::Desktop => 1,
                    End::Portal => 2,
                });
                w.0
            }
        }
    }

    pub fn decode(packet: &[u8]) -> Option<News> {
        let mut f = Fields(packet);
        let news = match f.byte()? {
            1 => News::Asking {
                portal: f.number()?,
            },
            2 => {
                let count = usize::from(f.byte()?);
                if count > MAX_STREAMS {
                    return None;
                }
                let mut streams = Vec::with_capacity(count);
                for _ in 0..count {
                    let node = f.number()?;
                    let position = f.pair()?;
                    let size = f.pair()?;
                    let said = f.flag()?;
                    let source_type = f.number()?;
                    streams.push(Stream {
                        node,
                        position,
                        size,
                        source_type: said.then_some(source_type),
                    });
                }
                News::Shared { streams }
            }
            3 => {
                let kind = f.byte()?;
                let text = plain(f.text(MAX_TEXT)?);
                News::NotShared(match kind {
                    1 => PortalError::NoBus(text),
                    2 => PortalError::NoPortal(text),
                    3 => PortalError::Declined,
                    4 => PortalError::Failed(text),
                    5 => PortalError::NoScreenCast(text),
                    _ => return None,
                })
            }
            4 => News::Ended(match f.byte()? {
                1 => End::Desktop,
                2 => End::Portal,
                _ => return None,
            }),
            5 => News::Approved { token: f.token()? },
            _ => return None,
        };
        f.end(news)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream(node: u32) -> Stream {
        Stream {
            node,
            position: Some((-1280, 56)),
            size: Some((i32::MAX, i32::MIN)),
            source_type: Some(1),
        }
    }

    fn all_news() -> Vec<News> {
        vec![
            News::Asking { portal: 5 },
            News::Approved { token: None },
            News::Approved {
                token: Some("b7e5".into()),
            },
            News::Shared { streams: vec![] },
            News::Shared {
                streams: vec![
                    stream(41),
                    Stream {
                        node: u32::MAX,
                        position: None,
                        size: None,
                        source_type: None,
                    },
                ],
            },
            News::NotShared(PortalError::NoBus("a".into())),
            News::NotShared(PortalError::NoPortal("b".into())),
            News::NotShared(PortalError::NoScreenCast("d".into())),
            News::NotShared(PortalError::Declined),
            News::NotShared(PortalError::Failed("c".into())),
            News::Ended(End::Desktop),
            News::Ended(End::Portal),
        ]
    }

    #[test]
    fn messages_arrive_as_they_were_sent() {
        for order in [
            Order::Share {
                token: None,
                portal: Vec::new(),
            },
            Order::Share {
                token: Some("t".repeat(MAX_TOKEN)),
                portal: vec!["/usr/libexec/xdg-desktop-portal".into(), "/b".into()],
            },
            Order::Close,
        ] {
            assert_eq!(Order::decode(&order.encode()), Some(order));
        }
        for news in all_news() {
            assert_eq!(News::decode(&news.encode()), Some(news));
        }
    }

    #[test]
    fn the_longest_message_fits_a_packet() {
        let longest = News::Shared {
            streams: (0..40).map(stream).collect(),
        };
        let packet = longest.encode();
        assert!(packet.len() <= MAX_PACKET, "{}", packet.len());
        let Some(News::Shared { streams }) = News::decode(&packet) else {
            panic!("not read");
        };
        assert_eq!(streams.len(), MAX_STREAMS);
        let token = Some("t".repeat(MAX_TOKEN));
        assert!(News::Approved { token }.encode().len() <= MAX_PACKET);
        let text = News::NotShared(PortalError::Failed("é".repeat(5000))).encode();
        assert!(text.len() <= MAX_PACKET);
        assert!(News::decode(&text).is_some());
    }

    #[test]
    fn a_packet_cut_short_or_longer_is_refused() {
        for news in all_news() {
            let packet = news.encode();
            for end in 0..packet.len() {
                assert_eq!(News::decode(&packet[..end]), None, "{news:?} to {end}");
            }
            let mut longer = packet.to_vec();
            longer.push(0);
            assert_eq!(News::decode(&longer), None, "{news:?}");
        }
        assert_eq!(Order::decode(&[]), None);
        assert_eq!(Order::decode(&[2, 0]), None);
        assert_eq!(Order::decode(b"garbage"), None);
    }

    #[test]
    fn numbers_out_of_range_are_refused() {
        // More streams than are ever sent.
        let mut packet = vec![2, (MAX_STREAMS + 1) as u8];
        packet.resize(MAX_PACKET, 0);
        assert_eq!(News::decode(&packet), None);
        // A flag that is neither.
        assert_eq!(News::decode(&[5, 7]), None);
        // A text longer than allowed, all of it there.
        let mut packet = vec![3, 4];
        packet.extend_from_slice(&(MAX_TEXT as u16 + 1).to_le_bytes());
        packet.resize(4 + MAX_TEXT + 1, b'x');
        assert_eq!(News::decode(&packet), None);
        // Not text.
        assert_eq!(News::decode(&[3, 4, 1, 0, 0xff]), None);
        assert_eq!(News::decode(&[4, 9]), None);
        assert_eq!(News::decode(&[9]), None);
    }

    #[test]
    fn any_bytes_are_read_without_a_panic() {
        // A small generator of our own: the same bytes at every run.
        let mut x = 0x9e37_79b9_u32;
        for len in (0..200).cycle().take(20_000) {
            let bytes: Vec<u8> = (0..len)
                .map(|i| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let b = (x >> 24) as u8;
                    // Small numbers get further into a message.
                    if i < 4 {
                        b % 6
                    } else {
                        b
                    }
                })
                .collect();
            let _ = News::decode(&bytes);
            let _ = Order::decode(&bytes);
        }
    }

    #[test]
    fn an_error_is_one_line_of_the_log() {
        let packet = News::NotShared(PortalError::Failed("a\nb\u{1b}[31m".into())).encode();
        assert_eq!(
            News::decode(&packet),
            Some(News::NotShared(PortalError::Failed("a b [31m".into())))
        );
        // Also when the helper didn't clean it.
        let raw = [3, 4, 3, 0, b'a', b'\n', b'b'];
        assert_eq!(
            News::decode(&raw),
            Some(News::NotShared(PortalError::Failed("a b".into())))
        );
    }

    #[test]
    fn a_token_too_long_to_keep_is_none() {
        let news = News::Approved {
            token: Some("t".repeat(MAX_TOKEN + 1)),
        };
        assert_eq!(
            News::decode(&news.encode()),
            Some(News::Approved { token: None })
        );
    }

    #[test]
    fn debug_never_prints_the_token() {
        let token = Some("secret".to_owned());
        let order = Order::Share {
            token: token.clone(),
            portal: Vec::new(),
        };
        let news = News::Approved { token };
        assert!(!format!("{order:?} {news:?}").contains("secret"));
    }
}
