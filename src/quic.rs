//! QUIC hides its first packets behind a key that everybody on the way can work out (RFC 9001, 5.2). Behind it
//! is the same handshake as in TLS 1.3.

use crate::bytes::{Bytes, Puzzle};
use crate::tls::{messages, Said};
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use hkdf::Hkdf;
use sha2::Sha256;

struct Version {
    salt: [u8; 20],
    labels: [&'static str; 3],
    initial: u8,
}

fn version(id: usize) -> Option<Version> {
    const ONE: [&str; 3] = ["quic key", "quic iv", "quic hp"];
    Some(match id {
        1 => Version {
            salt: [
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            labels: ONE,
            initial: 0,
        },
        0x6b33_43cf => Version {
            salt: [
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
            labels: ["quicv2 key", "quicv2 iv", "quicv2 hp"],
            initial: 1,
        },
        _ => return None,
    })
}

fn expand(secret: &[u8], label: &str, out: &mut [u8]) {
    let info = [&[0, out.len() as u8, 6 + label.len() as u8][..], b"tls13 ", label.as_bytes(), &[0]].concat();
    if let Ok(h) = Hkdf::<Sha256>::from_prk(secret) {
        let _ = h.expand(&info, out);
    }
}

#[derive(Default)]
pub struct Quic {
    /// The name the client first gave to the connection. The keys come from it.
    id: Option<Vec<u8>>,
    /// Pieces of the handshake from the client and from the server.
    parts: [Puzzle; 2],
}

impl Quic {
    /// The first packet of a connection, in a version that is known.
    pub fn looks_like(data: &[u8]) -> bool {
        data.len() >= 1200 && data[0] & 0xc0 == 0xc0 && Bytes(&data[1..]).number(4).and_then(version).is_some_and(|v| data[0] >> 4 & 3 == v.initial)
    }

    /// One datagram, which can hold several packets.
    pub fn add(&mut self, side: usize, datagram: &[u8]) {
        let mut d = Bytes(datagram);
        while !d.0.is_empty() {
            let Some(rest) = self.packet(side, d.0) else { break };
            d.0 = rest;
        }
    }

    pub fn said(&self, side: usize) -> Said {
        Said { messages: messages(&self.parts[side].front()), changed: false }
    }

    fn packet<'a>(&mut self, side: usize, data: &'a [u8]) -> Option<&'a [u8]> {
        let mut d = Bytes(data);
        let first = d.number(1)? as u8;
        if first & 0x80 == 0 {
            return None;
        }
        let version = version(d.number(4)?)?;
        let to = d.part(1)?.0.to_vec();
        d.part(1)?;
        let kind = first >> 4 & 3;
        if kind == (version.initial + 3) % 4 {
            // the server asked for another try; the next packet of the client has a new name
            self.id = None;
            return None;
        }
        if kind == version.initial {
            let token = d.varint()?;
            d.take(token)?;
        }
        let length = d.varint()?;
        let at = data.len() - d.0.len();
        d.take(length)?;
        if kind == version.initial {
            let id = if side == 0 { self.id.get_or_insert(to.clone()).clone() } else { self.id.clone()? };
            let packet = &data[..at + length];
            let plain = open(&version, &id, side, packet, at).or_else(|| (side == 0).then(|| open(&version, &to, side, packet, at)).flatten());
            self.frames(side, &plain?);
        }
        Some(d.0)
    }

    fn frames(&mut self, side: usize, plain: &[u8]) -> Option<()> {
        let mut d = Bytes(plain);
        loop {
            match d.varint()? {
                0 | 1 => {}
                kind @ (2 | 3) => {
                    // up to where, how late, how many ranges, and the ranges
                    d.varint()?;
                    d.varint()?;
                    let ranges = d.varint()?;
                    for _ in 0..1 + 2 * ranges + if kind == 3 { 3 } else { 0 } {
                        d.varint()?;
                    }
                }
                6 => {
                    let at = d.varint()?;
                    let length = d.varint()?;
                    self.parts[side].add(at, d.take(length)?);
                }
                _ => return None,
            }
        }
    }
}

/// Takes the cover off a packet. `at` is where the packet number starts.
fn open(version: &Version, id: &[u8], side: usize, packet: &[u8], at: usize) -> Option<Vec<u8>> {
    let (_, initial) = Hkdf::<Sha256>::extract(Some(&version.salt), id);
    let mut secret = [0; 32];
    let label = ["client in", "server in"][side];
    initial.expand(&[&[0, 32, 6 + label.len() as u8][..], b"tls13 ", label.as_bytes(), &[0]].concat(), &mut secret).ok()?;
    let (mut key, mut iv, mut cover) = ([0; 16], [0; 12], [0; 16]);
    expand(&secret, version.labels[0], &mut key);
    expand(&secret, version.labels[1], &mut iv);
    expand(&secret, version.labels[2], &mut cover);
    // the header has a cover of its own
    let mut mask = Array::from(<[u8; 16]>::try_from(packet.get(at + 4..at + 20)?).ok()?);
    Aes128::new(&cover.into()).encrypt_block(&mut mask);
    let mut header = packet[..at].to_vec();
    header[0] ^= mask[0] & 15;
    let digits = (header[0] & 3) as usize + 1;
    header.extend(packet[at..at + digits].iter().zip(&mask[1..]).map(|(a, b)| a ^ b));
    for (i, b) in header[at..].iter().rev().enumerate() {
        iv[11 - i] ^= b;
    }
    let payload = Payload { msg: &packet[at + digits..], aad: &header };
    Aes128Gcm::new(&key.into()).decrypt(&iv.into(), payload).ok()
}
