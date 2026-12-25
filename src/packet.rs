//! From the bytes on the wire to who says what to whom.

use crate::bytes::Bytes;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub type Place = (IpAddr, u16);

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Carrier {
    Tcp { seq: u32, first: bool, answer: bool, last: bool },
    Udp,
    /// The packets of an IPsec tunnel. Their keys come from an IKE exchange between the same two addresses.
    Esp,
}

pub struct Segment<'a> {
    pub from: Place,
    pub to: Place,
    pub carrier: Carrier,
    pub data: &'a [u8],
    /// Size of the whole packet, headers included, also if the recording cut it off.
    pub size: usize,
}

/// `Err` for a kind of recording that is not known, `Ok(None)` for packets that are nobody's mail.
pub fn read(link: u32, data: &[u8]) -> Result<Option<Segment<'_>>, u32> {
    let mut d = Bytes(data);
    let start = match link {
        1 => ethernet(d),
        // the loopback of BSD and macOS, with the kind of address in front
        0 | 108 => d.take(4).map(|_| d.0),
        12 | 14 | 101 | 228 | 229 => Some(data),
        // "any" on Linux, in both versions
        113 => d.take(14).and_then(|_| inside(d)),
        276 => d.number(2).and_then(|kind| d.take(18).and_then(|_| payload(kind, d))),
        other => return Err(other),
    };
    Ok(start.and_then(ip))
}

fn ethernet(mut d: Bytes<'_>) -> Option<&[u8]> {
    d.take(12)?;
    inside(d)
}

fn inside(mut d: Bytes<'_>) -> Option<&[u8]> {
    let kind = d.number(2)?;
    payload(kind, d)
}

fn payload(mut kind: usize, mut d: Bytes<'_>) -> Option<&[u8]> {
    loop {
        match kind {
            0x0800 | 0x86dd => return Some(d.0),
            // virtual networks
            0x8100 | 0x88a8 | 0x9100 => {
                d.take(2)?;
                kind = d.number(2)?;
            }
            // PPPoE, as many DSL lines use it
            0x8864 => {
                d.take(6)?;
                kind = match d.number(2)? {
                    0x0021 => 0x0800,
                    0x0057 => 0x86dd,
                    _ => return None,
                };
            }
            _ => return None,
        }
    }
}

fn ip(data: &[u8]) -> Option<Segment<'_>> {
    let mut d = Bytes(data);
    let (from, to, mut next, size): (IpAddr, IpAddr, usize, usize);
    if data.first()? >> 4 == 4 {
        let header = (data[0] & 15) as usize * 4;
        let mut h = Bytes(d.take(header.max(20))?);
        h.take(2)?;
        // network cards that cut big packets into small ones themselves leave the length empty
        size = Some(h.number(2)?).filter(|&s| s > 0).unwrap_or(data.len());
        h.take(2)?;
        if h.number(2)? & 0x1fff != 0 {
            return None; // not the first piece of a packet
        }
        h.take(1)?;
        next = h.number(1)?;
        h.take(2)?;
        from = Ipv4Addr::from(<[u8; 4]>::try_from(h.take(4)?).ok()?).into();
        to = Ipv4Addr::from(<[u8; 4]>::try_from(h.take(4)?).ok()?).into();
    } else if data[0] >> 4 == 6 {
        d.take(4)?;
        size = Some(d.number(2)?).filter(|&s| s > 0).map_or(data.len(), |s| s + 40);
        next = d.number(1)?;
        d.take(1)?;
        from = plain(Ipv6Addr::from(<[u8; 16]>::try_from(d.take(16)?).ok()?));
        to = plain(Ipv6Addr::from(<[u8; 16]>::try_from(d.take(16)?).ok()?));
        while matches!(next, 0 | 43 | 44 | 60) {
            let kind = next;
            next = d.number(1)?;
            let length = d.number(1)?;
            let more = d.take(6)?;
            if kind == 44 && (more[0] as usize) << 8 | (more[1] & 0xf8) as usize != 0 {
                return None;
            }
            if kind != 44 {
                d.take(length * 8)?;
            }
        }
    } else {
        return None;
    }
    // what follows the packet on the wire only fills it up
    let used = data.len() - d.0.len();
    d.0 = &d.0[..d.0.len().min(size.saturating_sub(used))];
    if crowd(to) {
        return None;
    }
    let segment = |ports: (u16, u16), carrier, data| Segment { from: (from, ports.0), to: (to, ports.1), carrier, data, size };
    Some(match next {
        // packets inside of packets
        4 | 41 => return ip(d.0),
        6 => {
            let ports = (d.number(2)? as u16, d.number(2)? as u16);
            let seq = d.number(4)? as u32;
            d.take(4)?;
            let (length, flags) = (d.number(1)? >> 4, d.number(1)?);
            d.take(6 + (length * 4).checked_sub(20)?)?;
            let carrier = Carrier::Tcp { seq, first: flags & 2 != 0, answer: flags & 16 != 0, last: flags & 5 != 0 };
            segment(ports, carrier, d.0)
        }
        17 => {
            let ports = (d.number(2)? as u16, d.number(2)? as u16);
            d.take(4)?;
            segment(ports, Carrier::Udp, d.0)
        }
        50 => segment((0, 0), Carrier::Esp, d.0),
        _ => return None,
    })
}

/// IPv4 addresses that are written as IPv6 addresses.
fn plain(a: Ipv6Addr) -> IpAddr {
    a.to_ipv4_mapped().map_or(a.into(), IpAddr::from)
}

/// Shouted to everybody on the local network, for example to find printers.
fn crowd(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_multicast() || a.is_broadcast() || a.octets()[3] == 255,
        IpAddr::V6(a) => a.is_multicast(),
    }
}
