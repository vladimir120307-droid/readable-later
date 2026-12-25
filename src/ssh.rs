//! SSH: both sides send lists of what they know. The first entry of the client that the server knows too wins.

use crate::bytes::Bytes;
use crate::verdict::{Class::*, Fault::*, Verdict};

pub fn looks_like(stream: &[u8]) -> bool {
    stream.starts_with(b"SSH-2.0-") || stream.starts_with(b"SSH-1.99-")
}

fn sealed(name: &str) -> bool {
    ["mlkem", "sntrup", "kyber", "ntru", "frodo", "mceliece"].iter().any(|k| name.contains(k))
}

/// The names are from iana.org/assignments/ssh-parameters.
fn old(name: &str) -> bool {
    ["diffie-hellman-", "ecdh-", "ecmqv-", "curve", "gss-", "rsa1024-", "rsa2048-", "sm2"].iter().any(|k| name.starts_with(k))
}

/// The list of key exchanges after the greeting.
fn list(stream: &[u8]) -> Option<Vec<String>> {
    let end = stream.windows(1).position(|b| b == b"\n")?;
    let mut d = Bytes(&stream[end + 1..]);
    loop {
        let mut packet = d.part(4)?;
        let fill = packet.number(1)?;
        let mut content = Bytes(packet.0.get(..packet.0.len().checked_sub(fill)?)?);
        if content.number(1)? == 20 {
            content.take(16)?;
            let names = String::from_utf8_lossy(content.part(4)?.0).into_owned();
            let real = |n: &&str| !n.starts_with("ext-info") && !n.starts_with("kex-strict");
            return Some(names.split(',').filter(real).map(String::from).collect());
        }
    }
}

pub fn judge(client: &[u8], server: &[u8]) -> Option<Verdict> {
    let (Some(ours), Some(theirs)) = (list(client), list(server)) else { return None };
    let Some(taken) = ours.iter().find(|n| theirs.contains(n)) else {
        return Some(Verdict::new(Unknown, "SSH", "The two sides know no common key exchange, so nothing was sent.", Nobody));
    };
    let name = taken.split('@').next().unwrap();
    let how = format!("SSH, {name}");
    let can = |l: &[String]| l.iter().any(|n| sealed(n));
    Some(if sealed(taken) {
        Verdict::new(Sealed, how, "", Nobody)
    } else if !old(name) {
        Verdict::new(Unknown, how, "This key exchange is newer than this program.", Nobody)
    } else if can(&ours) && !can(&theirs) {
        Verdict::new(Later, how, "The program offered a key exchange that withstands quantum computers, the server knows none.", Server)
    } else if can(&ours) {
        Verdict::new(Later, how, "Both sides know a better key exchange, but the program asked for this one first.", Client)
    } else {
        Verdict::new(Later, how, "The program does not offer a key exchange that withstands quantum computers.", Client)
    })
}
