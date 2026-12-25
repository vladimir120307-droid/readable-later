//! Recordings of network traffic: pcap and pcapng, as Wireshark, tcpdump and pktmon write them. PCAPdroid on
//! Android also notes the app of every packet.

use std::collections::HashMap;

/// One packet. `link` says what comes first in it, by the numbers of tcpdump.org/linktypes.html.
pub struct Packet<'a> {
    pub time: f64,
    pub link: u32,
    pub data: &'a [u8],
    /// The program, if the recording says it.
    pub program: Option<String>,
}

enum Kind {
    Unknown,
    /// Big endian, seconds per tick, link type.
    Pcap(bool, f64, u32),
    /// Big endian, link type and seconds per tick of every interface.
    Pcapng(bool, Vec<(u32, f64)>),
}

/// Takes a recording in pieces of any size, so that it can be a pipe or a file of many gigabytes.
pub struct Capture {
    rest: Vec<u8>,
    kind: Kind,
    /// The numbers of the apps on Android.
    apps: HashMap<u32, String>,
}

const LIMIT: usize = 1 << 24;

impl Default for Capture {
    fn default() -> Self {
        Capture { rest: Vec::new(), kind: Kind::Unknown, apps: HashMap::new() }
    }
}

impl Capture {
    pub fn push(&mut self, data: &[u8], each: &mut dyn FnMut(Packet)) -> Result<(), String> {
        self.rest.extend_from_slice(data);
        let mut at = 0;
        while let Some(used) = self.step(at, each)? {
            at += used;
        }
        self.rest.drain(..at);
        Ok(())
    }

    /// Reads one block and returns its length, or nothing if there is not enough yet.
    fn step(&mut self, at: usize, each: &mut dyn FnMut(Packet)) -> Result<Option<usize>, String> {
        let d = &self.rest[at..];
        let number = |i: usize, big: bool| {
            let b: [u8; 4] = d[i..i + 4].try_into().unwrap();
            if big { u32::from_be_bytes(b) } else { u32::from_le_bytes(b) }
        };
        if d.len() < 12 {
            return Ok(None);
        }
        if number(0, true) == 0x0a0d_0d0a {
            // a new section of a pcapng file
            let big = match number(8, true) {
                0x1a2b_3c4d => true,
                0x4d3c_2b1a => false,
                _ => return Err("This is not a recording of network traffic.".into()),
            };
            self.kind = Kind::Pcapng(big, Vec::new());
            let length = number(4, big) as usize;
            return if (28..LIMIT).contains(&length) { Ok((d.len() >= length).then_some(length)) } else { Err(damaged()) };
        }
        match &mut self.kind {
            Kind::Unknown => {
                if d.len() < 24 {
                    return Ok(None);
                }
                let (big, tick) = match number(0, true) {
                    0xa1b2_c3d4 => (true, 1e-6),
                    0xd4c3_b2a1 => (false, 1e-6),
                    0xa1b2_3c4d => (true, 1e-9),
                    0x4d3c_b2a1 => (false, 1e-9),
                    0x1f8b_0800..=0x1f8b_08ff => return Err("This file is packed with gzip. Unpack it first.".into()),
                    _ => return Err("This is not a recording of network traffic. It has to be a pcap or pcapng file.".into()),
                };
                self.kind = Kind::Pcap(big, tick, number(20, big) & 0xffff);
                Ok(Some(24))
            }
            Kind::Pcap(big, tick, link) => {
                if d.len() < 16 {
                    return Ok(None);
                }
                let length = number(8, *big) as usize;
                if length > LIMIT {
                    return Err(damaged());
                }
                let Some(data) = d.get(16..16 + length) else { return Ok(None) };
                let time = number(0, *big) as f64 + number(4, *big) as f64 * *tick;
                each(Packet { time, link: *link, data, program: app(data) });
                Ok(Some(16 + length))
            }
            Kind::Pcapng(big, interfaces) => {
                let (kind, length) = (number(0, *big), number(4, *big) as usize);
                if !(12..LIMIT).contains(&length) || length % 4 != 0 {
                    return Err(damaged());
                }
                let Some(block) = d.get(..length) else { return Ok(None) };
                match kind {
                    1 if length >= 20 => {
                        let link = number(8, *big);
                        let tick = match option(&block[16..length - 4], 9, *big).and_then(|o| o.first()) {
                            Some(v) if v & 0x80 != 0 => 0.5f64.powi((v & 0x7f) as i32),
                            Some(&v) => 0.1f64.powi(v as i32),
                            None => 1e-6,
                        };
                        interfaces.push((if *big { link >> 16 } else { link & 0xffff }, tick));
                    }
                    6 if length >= 32 => {
                        let kept = number(20, *big) as usize;
                        if let (Some(&(link, tick)), Some(data)) = (interfaces.get(number(8, *big) as usize), block.get(28..28 + kept)) {
                            let time = ((number(12, *big) as u64) << 32 | number(16, *big) as u64) as f64 * tick;
                            // PCAPdroid notes "u-" and the number of the app
                            let notes = block.get(28 + kept.div_ceil(4) * 4..length - 4).unwrap_or(&[]);
                            let number = option(notes, 1, *big).and_then(|n| std::str::from_utf8(n).ok()?.strip_prefix("u-")?.parse().ok());
                            let program = number.and_then(|n: u32| self.apps.get(&n).cloned()).or_else(|| app(data));
                            each(Packet { time, link, data, program });
                        }
                    }
                    3 if length >= 16 => {
                        if let Some(&(link, _)) = interfaces.first() {
                            let kept = (number(8, *big) as usize).min(length - 16);
                            each(Packet { time: 0.0, link, data: &block[12..12 + kept], program: None });
                        }
                    }
                    // a block of PCAPdroid: the number of an app, the lengths of its two names, and the names
                    0xbad | 0x4000_0bad if length >= 26 && number(8, *big) == 62652 && block[14] == 1 => {
                        let (package, name) = (block[20] as usize, block[21] as usize);
                        let names = &block[22..length - 4];
                        if let Some(name) = names.get(package..package + name).filter(|n| !n.is_empty()).or(names.get(..package)) {
                            self.apps.insert(number(16, *big), String::from_utf8_lossy(name).into());
                        }
                    }
                    _ => {}
                }
                Ok(Some(length))
            }
        }
    }
}

/// The first option of a kind.
fn option(mut options: &[u8], kind: usize, big: bool) -> Option<&[u8]> {
    let short = |b: &[u8]| if big { u16::from_be_bytes([b[0], b[1]]) } else { u16::from_le_bytes([b[0], b[1]]) } as usize;
    while options.len() >= 4 {
        let (code, length) = (short(options), short(&options[2..]));
        if code == kind {
            return options.get(4..4 + length);
        }
        options = options.get(4 + length.div_ceil(4) * 4..).filter(|_| code != 0)?;
    }
    None
}

/// PCAPdroid also puts the app behind each packet: a fixed number, the number of the app, its name and a checksum.
fn app(data: &[u8]) -> Option<String> {
    let end = &data[data.len().checked_sub(32)?..];
    let name = end.strip_prefix(&[1, 7, 0x20, 0x21])?.get(4..24)?.split(|&b| b == 0).next()?;
    // long names are cut, sometimes in the middle of a letter
    let name = String::from_utf8_lossy(name);
    Some(name.trim_end_matches('\u{fffd}').to_string()).filter(|n| !n.is_empty())
}

fn damaged() -> String {
    "The recording is damaged.".into()
}
