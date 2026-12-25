//! The key exchange of IPsec tunnels: IKEv2, and IKEv1 as far as it can be told apart.

use crate::bytes::Bytes;
use crate::verdict::{Class::*, Fault::*, Verdict};

pub fn looks_like(data: &[u8]) -> bool {
    let d = data.strip_prefix(&[0; 4]).unwrap_or(data);
    d.len() >= 28 && matches!(d[17], 0x10 | 0x20) && Bytes(&d[24..]).number(4) == Some(d.len())
}

/// The numbers are from iana.org/assignments/ikev2-parameters.
fn group(id: usize) -> (String, Option<bool>) {
    let name = match id {
        1 => "MODP-768",
        2 => "MODP-1024",
        5 => "MODP-1536",
        14 => "MODP-2048",
        15 => "MODP-3072",
        16 => "MODP-4096",
        17 => "MODP-6144",
        18 => "MODP-8192",
        19 => "P-256",
        20 => "P-384",
        21 => "P-521",
        31 => "X25519",
        32 => "X448",
        33 | 34 => "GOST R 34.10",
        35 => return ("ML-KEM-512".into(), Some(true)),
        36 => return ("ML-KEM-768".into(), Some(true)),
        37 => return ("ML-KEM-1024".into(), Some(true)),
        _ => return (format!("group {id}"), (id < 35).then_some(false)),
    };
    (name.into(), Some(false))
}

#[derive(Default)]
struct Message {
    exchange: usize,
    /// Key exchanges in the proposals: the main one and those that are added to it (RFC 9370).
    groups: Vec<usize>,
    /// Both sides also mix in a key that they shared beforehand (RFC 8784).
    shared: bool,
}

fn message(data: &[u8]) -> Option<Message> {
    let mut d = Bytes(data.strip_prefix(&[0; 4]).unwrap_or(data));
    d.take(16)?;
    let mut next = d.number(1)?;
    let old = d.number(1)? == 0x10;
    let mut m = Message { exchange: d.number(1)?, ..Message::default() };
    d.take(9)?;
    while next != 0 {
        let kind = next;
        next = d.number(1)?;
        d.take(1)?;
        let length = d.number(2)?;
        let mut body = Bytes(d.take(length.checked_sub(4)?)?);
        match kind {
            1 if old => {
                body.take(8)?;
                proposals(body, true, &mut m.groups);
            }
            33 => {
                proposals(body, false, &mut m.groups);
            }
            41 => {
                body.take(2)?;
                m.shared |= body.number(2)? == 16435;
            }
            _ => {}
        }
    }
    Some(m)
}

fn proposals(mut d: Bytes, old: bool, out: &mut Vec<usize>) -> Option<()> {
    loop {
        d.take(2)?;
        let length = d.number(2)?;
        let mut p = Bytes(d.take(length.checked_sub(4)?)?);
        p.take(2)?;
        let name = p.number(1)?;
        p.take(1 + name)?;
        while let Some(_) = p.take(2) {
            let length = p.number(2)?;
            let mut t = Bytes(p.take(length.checked_sub(4)?)?);
            let kind = t.number(1)?;
            t.take(1)?;
            let id = t.number(2)?;
            if !old && (kind == 4 || (6..=12).contains(&kind)) && id != 0 && !out.contains(&id) {
                out.push(id);
            }
            // in IKEv1 the group is one of the attributes
            while let (true, Some(name), Some(value)) = (old, t.number(2), t.number(2)) {
                if name == 0x8004 && !out.contains(&value) {
                    out.push(value);
                } else if name & 0x8000 == 0 {
                    t.take(value)?;
                }
            }
        }
    }
}

pub fn judge(client: &[u8], server: &[u8]) -> Option<Verdict> {
    let (ours, theirs) = (message(client)?, message(server)?);
    if !matches!(theirs.exchange, 2 | 4 | 34) || theirs.groups.is_empty() {
        return None;
    }
    let names: Vec<_> = theirs.groups.iter().map(|&g| group(g)).collect();
    let how = format!("IPsec, {}", names.iter().map(|n| n.0.as_str()).collect::<Vec<_>>().join(" + "));
    Some(if names.iter().any(|n| n.1 == Some(true)) {
        Verdict::new(Sealed, how, "", Nobody)
    } else if ours.shared && theirs.shared {
        Verdict::new(Sealed, how, "A key that both sides had before is mixed in (RFC 8784).", Nobody)
    } else if names.iter().any(|n| n.1.is_none()) {
        Verdict::new(Unknown, how, "This key exchange is newer than this program.", Nobody)
    } else if ours.groups.iter().any(|&g| group(g).1 == Some(true)) {
        Verdict::new(Later, how, "The other side did not take the additional key exchange with ML-KEM.", Server)
    } else {
        Verdict::new(Later, how, "The side that opened the tunnel does not offer a key exchange that withstands quantum computers.", Client)
    })
}
