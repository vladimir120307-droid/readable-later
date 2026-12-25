//! TLS and DTLS: which key exchange was offered and which one was taken.

use crate::bytes::{Bytes, Puzzle};
use crate::verdict::{Class::*, Fault::*, Verdict};

/// What one side said during the handshake, as far as it was not encrypted yet.
#[derive(Default)]
pub struct Said {
    /// Handshake messages: kind and content.
    pub messages: Vec<(u8, Vec<u8>)>,
    /// The side went on with encryption.
    pub changed: bool,
}

impl Said {
    /// This side opened the connection.
    pub fn asks(&self) -> bool {
        self.messages.iter().any(|m| m.0 == 1)
    }
}

/// Name of a key exchange and whether it withstands quantum computers, if it is known here.
/// The numbers are from iana.org/assignments/tls-parameters.
pub fn group(id: u16) -> (String, Option<bool>) {
    let (name, sealed) = match id {
        0x0017 => ("P-256", false),
        0x0018 => ("P-384", false),
        0x0019 => ("P-521", false),
        0x001a | 0x001f => ("brainpoolP256r1", false),
        0x001b | 0x0020 => ("brainpoolP384r1", false),
        0x001c | 0x0021 => ("brainpoolP512r1", false),
        0x001d => ("X25519", false),
        0x001e => ("X448", false),
        0x0022..=0x0028 => ("GOST R 34.10", false),
        0x0029 => ("SM2", false),
        0x0100 => ("DH-2048", false),
        0x0101 => ("DH-3072", false),
        0x0102 => ("DH-4096", false),
        0x0103 => ("DH-6144", false),
        0x0104 => ("DH-8192", false),
        0x0200 => ("MLKEM512", true),
        0x0201 => ("MLKEM768", true),
        0x0202 => ("MLKEM1024", true),
        0x11e9 => ("SecP256r1MLKEM512", true),
        0x11ea => ("X25519MLKEM512", true),
        0x11eb => ("SecP256r1MLKEM768", true),
        0x11ec => ("X25519MLKEM768", true),
        0x11ed => ("SecP384r1MLKEM1024", true),
        0x11ee => ("SM2MLKEM768", true),
        0x11ef => ("X448MLKEM1024", true),
        0x11f0 => ("SecP384r1MLKEM768", true),
        0x6399 => ("X25519Kyber768Draft00", true),
        0x639a => ("SecP256r1Kyber768Draft00", true),
        // all others up to here are elliptic curves
        0x0001..=0x002c => return (format!("curve {id}"), Some(false)),
        _ => return (format!("key exchange {id}"), None),
    };
    (name.into(), Some(sealed))
}

/// Looks for the start of a handshake. Many protocols start in plain text and change to TLS later, for example
/// mail with STARTTLS, databases, remote desktops and everything that goes through a web proxy.
pub fn start(stream: &[u8], kind: u8) -> Option<usize> {
    (0..stream.len().saturating_sub(10)).find(|&i| {
        let s = &stream[i..];
        s[0] == 22 && s[1] == 3 && s[2] <= 4 && s[5] == kind && s[6] == 0 && s[9] == 3 && s[10] <= 3 && (s[3] as usize) < 0x41
    })
}

/// Handshake messages in a stream of TLS records.
pub fn records(stream: &[u8]) -> Said {
    let mut d = Bytes(stream);
    let mut talk = Vec::new();
    let mut changed = false;
    while let (Some(kind), Some(_)) = (d.number(1), d.number(2)) {
        let whole = d.part(2);
        // the last record may still be on its way
        let content = whole.as_ref().map_or(d.0, |r| r.0);
        match kind {
            // a server that asks for another try says so before the real answer
            22 if !changed || greeting(content) => talk.extend(content),
            20 | 23 => changed = true,
            _ => {}
        }
        if whole.is_none() {
            break;
        }
    }
    Said { messages: messages(&talk), changed }
}

/// A whole hello, and not something encrypted.
fn greeting(piece: &[u8]) -> bool {
    matches!(piece.first(), Some(1 | 2)) && Bytes(&piece[1..]).number(3) == Some(piece.len().wrapping_sub(4))
}

pub fn messages(talk: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut d = Bytes(talk);
    let mut out = Vec::new();
    while let (Some(kind), Some(body)) = (d.number(1), d.part(3)) {
        out.push((kind as u8, body.0.to_vec()));
    }
    out
}

/// The same for DTLS, which cuts messages into numbered pieces, one datagram after another.
#[derive(Default)]
pub struct Datagrams {
    /// The messages in their order: number, kind, length and pieces.
    parts: Vec<(usize, u8, usize, Puzzle)>,
    changed: bool,
}

impl Datagrams {
    pub fn looks_like(data: &[u8]) -> bool {
        data.len() > 13 && (20..=26).contains(&data[0]) && data[1] == 254 && matches!(data[2], 253 | 255)
    }

    pub fn add(&mut self, datagram: &[u8]) {
        let mut d = Bytes(datagram);
        while let (Some(kind), Some(_), Some(epoch), Some(_), Some(mut body)) =
            (d.number(1), d.number(2), d.number(2), d.number(6), d.part(2))
        {
            self.changed |= matches!(kind, 20 | 23) || epoch > 0;
            while let (22, 0, Some(kind), Some(length), Some(turn), Some(at), Some(piece)) =
                (kind, epoch, body.number(1), body.number(3), body.number(2), body.number(3), body.part(3))
            {
                match self.parts.binary_search_by_key(&turn, |p| p.0) {
                    Ok(i) => self.parts[i].3.add(at, piece.0),
                    Err(i) if self.parts.len() < 32 => {
                        self.parts.insert(i, (turn, kind as u8, length, Puzzle::default()));
                        self.parts[i].3.add(at, piece.0);
                    }
                    Err(_) => {}
                }
            }
        }
    }

    pub fn said(&self) -> Said {
        // up to the first one that is missing or not complete
        let first = self.parts.first().map_or(0, |p| p.0);
        let whole = self.parts.iter().enumerate().map(|(i, p)| (p.0 == first + i, p.1, p.2, p.3.front()));
        let messages = whole.take_while(|(next, _, length, front)| *next && front.len() >= *length).map(|(_, kind, _, front)| (kind, front));
        Said { messages: messages.collect(), changed: self.changed }
    }
}

#[derive(Default)]
struct Offer {
    name: Option<String>,
    groups: Vec<u16>,
    versions: Vec<u16>,
}

/// Random numbers that browsers mix in so that servers get used to unknown values.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn offer(body: &[u8], datagrams: bool) -> Option<Offer> {
    let mut d = Bytes(body);
    let mut o = Offer { versions: vec![d.number(2)? as u16], ..Offer::default() };
    d.take(32)?;
    d.part(1)?;
    if datagrams {
        d.part(1)?;
    }
    d.part(2)?;
    d.part(1)?;
    let mut extensions = d.part(2).unwrap_or(Bytes(&[]));
    while let (Some(kind), Some(mut e)) = (extensions.number(2), extensions.part(2)) {
        match kind {
            0 => {
                let mut names = e.part(2).unwrap_or(e);
                if let (Some(0), Some(name)) = (names.number(1), names.part(2)) {
                    o.name = String::from_utf8(name.0.to_vec()).ok().filter(|n| n.chars().all(|c| c.is_ascii_graphic()));
                }
            }
            10 | 43 => {
                let list = if kind == 10 { &mut o.groups } else { &mut o.versions };
                let mut values = e.part(if kind == 10 { 2 } else { 1 }).unwrap_or(Bytes(&[]));
                list.extend(std::iter::from_fn(|| values.number(2)).map(|v| v as u16).filter(|&v| !grease(v)));
            }
            _ => {}
        }
    }
    Some(o)
}

struct Answer {
    version: u16,
    cipher: u16,
    group: Option<u16>,
    again: bool,
}

/// The random number of a server that only asks for another try.
const RETRY: [u8; 8] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11];

fn answer(body: &[u8]) -> Option<Answer> {
    let mut d = Bytes(body);
    let mut a = Answer { version: d.number(2)? as u16, cipher: 0, group: None, again: d.take(32)?.starts_with(&RETRY) };
    d.part(1)?;
    a.cipher = d.number(2)? as u16;
    d.take(1)?;
    let mut extensions = d.part(2).unwrap_or(Bytes(&[]));
    while let (Some(kind), Some(mut e)) = (extensions.number(2), extensions.part(2)) {
        match kind {
            43 => a.version = e.number(2)? as u16,
            51 => a.group = Some(e.number(2)? as u16),
            _ => {}
        }
    }
    Some(a)
}

/// Cipher suites that only check who is talking and leave the content readable.
fn no_cipher(suite: u16) -> bool {
    matches!(suite, 0x0001..=0x0002 | 0x002c..=0x002e | 0x003b | 0x00b0..=0x00b1 | 0x00b4..=0x00b5 | 0x00b8..=0x00b9 | 0xc001 | 0xc006
        | 0xc00b | 0xc010 | 0xc015 | 0xc039..=0xc03b | 0xc0b4..=0xc0b5)
}

/// Cipher suites whose key also depends on a secret that both sides had before (PSK).
fn by_secret(suite: u16) -> bool {
    matches!(suite, 0x008a..=0x0095 | 0x00a8..=0x00af | 0x00b2..=0x00b3 | 0x00b6..=0x00b7 | 0xc033..=0xc038 | 0xc064..=0xc071
        | 0xc08e..=0xc09b | 0xc0a4..=0xc0ab | 0xccab..=0xccae | 0xd001..=0xd005)
}

fn first_words(client: &Said, on: &str) -> Option<Offer> {
    let hello = client.messages.iter().rfind(|m| m.0 == 1)?;
    offer(&hello.1, on == "DTLS")
}

/// The best offer that withstands quantum computers.
fn best(offer: &Offer) -> Option<String> {
    offer.groups.iter().map(|&g| group(g)).find(|g| g.1 == Some(true)).map(|g| g.0)
}

/// Judges a handshake as soon as the server has answered. `on` is TLS, DTLS or QUIC.
pub fn judge(client: &Said, server: &Said, on: &str) -> Option<Verdict> {
    let offer = first_words(client, on);
    let answer = server.messages.iter().filter(|m| m.0 == 2).filter_map(|m| answer(&m.1)).rfind(|a| !a.again)?;
    let mut verdict = verdict(offer.as_ref(), &answer, server, on)?;
    verdict.name = offer.and_then(|o| o.name);
    Some(verdict)
}

/// What can be said if there is no answer. It is still certain if there was nothing good to choose from.
pub fn half(client: &Said, on: &str) -> Option<Verdict> {
    let offer = first_words(client, on)?;
    let mut verdict = if best(&offer).is_some() {
        Verdict::new(Unknown, on, "The answer of the server is not in the recording.", Nobody)
    } else {
        Verdict::new(Later, on, OLD_CLIENT, Client)
    };
    verdict.name = offer.name;
    Some(verdict)
}

fn verdict(offer: Option<&Offer>, answer: &Answer, server: &Said, on: &str) -> Option<Verdict> {
    let best = offer.and_then(best);
    // if the start is missing, nobody can be blamed
    let old = || if offer.is_some() { (OLD_CLIENT, Client) } else { ("", Nobody) };
    let number = match answer.version {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        0xfeff => "DTLS 1.0",
        0xfefd => "DTLS 1.2",
        0xfefc => "DTLS 1.3",
        _ => "TLS",
    };
    let protocol = if on == "QUIC" { on } else { number };
    if no_cipher(answer.cipher) {
        return Some(Verdict::new(Open, protocol, "The two sides agreed on a cipher that does not encrypt anything.", Server));
    }
    if matches!(answer.version, 0x0304 | 0xfefc) {
        let Some(id) = answer.group else {
            return Some(Verdict::new(Unknown, protocol, EARLIER, Nobody));
        };
        let (name, sealed) = group(id);
        let how = format!("{protocol}, {name}");
        return Some(if sealed == Some(true) {
            Verdict::new(Sealed, how, "", Nobody)
        } else if sealed.is_none() {
            Verdict::new(Unknown, how, "This key exchange is newer than this program.", Nobody)
        } else if let Some(best) = best {
            Verdict::new(Later, how, format!("The program offered {best}, the server did not take it."), Server)
        } else {
            Verdict::new(Later, how, old().0, old().1)
        });
    }
    if by_secret(answer.cipher) {
        return Some(Verdict::new(Sealed, format!("{protocol}, PSK"), "The key also depends on a secret that both sides had before.", Nobody));
    }
    // up to TLS 1.2 the server sends its half of the key in a message of its own
    let exchange = server.messages.iter().find(|m| m.0 == 12).map(|m| m.1.as_slice());
    let done = server.messages.iter().any(|m| m.0 == 14);
    let how = match exchange {
        Some([3, a, b, ..]) => group((*a as u16) << 8 | *b as u16).0,
        Some([a, b, ..]) => format!("DH-{}", ((*a as usize) << 8 | *b as usize) * 8),
        _ if done => {
            let why = "The key went over the line encrypted for the permanent key of the server. Whoever gets that one day, with a \
                       quantum computer or by breaking into the server, can read every recording.";
            let kind = if matches!(answer.cipher, 0x0080..=0x0083 | 0xc100..=0xc106 | 0xff85) { "GOST R 34.10" } else { "RSA" };
            return Some(Verdict::new(Later, format!("{protocol}, {kind}"), why, Server));
        }
        _ if server.changed => return Some(Verdict::new(Unknown, protocol, EARLIER, Nobody)),
        // the rest of the answer is still on its way
        _ => return None,
    };
    let how = format!("{protocol}, {how}");
    let modern = offer.is_some_and(|o| o.versions.iter().any(|v| matches!(v, 0x0304 | 0xfefc)));
    Some(if let Some(best) = best.filter(|_| modern) {
        Verdict::new(Later, how, format!("The program offered {best}, but the server only speaks {number}."), Server)
    } else if modern {
        Verdict::new(Later, how, format!("The server only speaks {number}, and the program offers nothing better either."), Server)
    } else {
        Verdict::new(Later, how, old().0, old().1)
    })
}

const OLD_CLIENT: &str = "The program does not offer a key exchange that withstands quantum computers.";
const EARLIER: &str = "This continues an earlier connection. How that one agreed on its key is not in the recording.";
