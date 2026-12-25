//! Puts packets together to conversations and asks the protocols what they make of them.

use crate::packet::{Carrier, Place, Segment};
use crate::quic::Quic;
use crate::tls::{self, Datagrams, Said};
use crate::verdict::{Class::*, Fault::*, Verdict};
use crate::{ike, plain, ssh};

/// How much of the start of a conversation is kept until it is clear what it is.
const ENOUGH: usize = 1 << 16;

/// What one side of a TCP connection said, put in order.
#[derive(Default)]
struct Side {
    next: Option<u32>,
    said: Vec<u8>,
    early: Vec<(u32, Vec<u8>)>,
}

impl Side {
    fn add(&mut self, seq: u32, first: bool, data: &[u8]) {
        if first {
            self.next = Some(seq.wrapping_add(1));
            return;
        }
        if data.is_empty() || self.said.len() >= ENOUGH {
            return;
        }
        let next = *self.next.get_or_insert(seq);
        let ahead = seq.wrapping_sub(next) as i32;
        if ahead > 0 {
            // something before this is still missing
            if self.early.len() < 64 {
                self.early.push((seq, data.to_vec()));
            }
            return;
        }
        // the start may have been here already
        let Some(new) = data.get(ahead.unsigned_abs() as usize..) else { return };
        self.said.extend(new);
        self.next = Some(next.wrapping_add(new.len() as u32));
        if let Some(i) = self.early.iter().position(|e| e.0.wrapping_sub(self.next.unwrap()) as i32 <= 0) {
            let (seq, data) = self.early.swap_remove(i);
            self.add(seq, false, &data);
        }
    }
}

pub struct Flow {
    pub client: Place,
    pub server: Place,
    pub esp: bool,
    pub udp: bool,
    pub bytes: usize,
    /// The part of it that is not headers.
    content: usize,
    pub program: Option<String>,
    /// How often somebody tried to find out the program.
    pub asked: u8,
    /// The first packet of a TCP connection is in the recording.
    started: bool,
    verdict: Option<Verdict>,
    sides: [Side; 2],
    quic: Option<Quic>,
    datagrams: [Datagrams; 2],
}

impl Flow {
    pub fn new(s: &Segment) -> Flow {
        let answer = match s.carrier {
            Carrier::Tcp { first: true, answer, .. } => answer,
            // no start: well-known ports are low and belong to servers
            _ => s.from.1 < 1024 && s.to.1 >= 1024 || s.from.1 < 49152 && s.to.1 >= 49152,
        };
        let (client, server) = if answer { (s.to, s.from) } else { (s.from, s.to) };
        Flow {
            client,
            server,
            esp: s.carrier == Carrier::Esp,
            udp: s.carrier == Carrier::Udp,
            bytes: 0,
            content: 0,
            program: None,
            asked: 0,
            started: matches!(s.carrier, Carrier::Tcp { first: true, .. }),
            verdict: None,
            sides: Default::default(),
            quic: None,
            datagrams: Default::default(),
        }
    }

    pub fn add(&mut self, s: &Segment) {
        self.bytes += s.size;
        self.content += s.data.len();
        if self.verdict.is_some() {
            return;
        }
        let side = (s.from != self.client) as usize;
        self.verdict = match s.carrier {
            Carrier::Tcp { seq, first, .. } => {
                self.sides[side].add(seq, first, s.data);
                if s.data.is_empty() { None } else { self.stream() }
            }
            Carrier::Udp => self.datagram(side, s.data),
            Carrier::Esp => None,
        };
        let full = self.sides.iter().map(|s| s.said.len()).sum::<usize>() > ENOUGH;
        if full && self.verdict.is_none() {
            self.verdict = Some(self.guess());
        }
        if self.verdict.is_some() {
            // nothing of the content is kept
            (self.sides, self.quic, self.datagrams) = Default::default();
        }
    }

    fn stream(&mut self) -> Option<Verdict> {
        if tls::start(&self.sides[1].said, 1).is_some() && tls::start(&self.sides[0].said, 1).is_none() {
            self.sides.swap(0, 1);
            std::mem::swap(&mut self.client, &mut self.server);
        }
        let [client, server] = [&self.sides[0].said, &self.sides[1].said];
        if ssh::looks_like(client) || ssh::looks_like(server) {
            return ssh::judge(client, server);
        }
        self.handshake()
    }

    /// What both sides said in a TLS handshake, whatever carries it.
    fn said(&self) -> Option<([Said; 2], &'static str)> {
        if let Some(quic) = &self.quic {
            return Some(([quic.said(0), quic.said(1)], "QUIC"));
        }
        let (mut said, on) = if self.udp {
            (self.datagrams.each_ref().map(|d| d.said()), "DTLS")
        } else {
            let part = |side: usize, kind| {
                let stream = &self.sides[side].said;
                tls::start(stream, kind).map(|at| tls::records(&stream[at..])).unwrap_or_default()
            };
            ([part(0, 1), part(1, 2)], "TLS")
        };
        // in calls between browsers either side can start
        if said[1].asks() {
            said.swap(0, 1);
        }
        said.iter().any(|s| !s.messages.is_empty()).then_some((said, on))
    }

    fn handshake(&self) -> Option<Verdict> {
        let ([client, server], on) = self.said()?;
        // without the question, it may still be on its way
        client.asks().then(|| tls::judge(&client, &server, on)).flatten()
    }

    fn datagram(&mut self, mut side: usize, data: &[u8]) -> Option<Verdict> {
        if self.quic.is_none() && Quic::looks_like(data) {
            if side == 1 {
                std::mem::swap(&mut self.client, &mut self.server);
                side = 0;
            }
            self.quic = Some(Quic::default());
        }
        if let Some(quic) = &mut self.quic {
            quic.add(side, data);
            return self.handshake();
        }
        if Datagrams::looks_like(data) {
            self.datagrams[side].add(data);
            return self.handshake();
        }
        if (data.starts_with(&[1, 0, 0, 0]) && data.len() == 148) || (data.starts_with(&[2, 0, 0, 0]) && data.len() == 92) {
            let why = "WireGuard only knows X25519. A preshared key on both sides withstands quantum computers, but whether there is one \
                       cannot be seen from outside.";
            return Some(Verdict::new(Later, "WireGuard, X25519", why, Nobody));
        }
        let said = &mut self.sides[side].said;
        if matches!(self.server.1, 500 | 4500) {
            if ike::looks_like(data) {
                *said = data.to_vec();
                return ike::judge(&self.sides[0].said, &self.sides[1].said);
            }
        } else if said.len() < 2048 {
            said.extend(data);
        }
        None
    }

    /// The best that can be said right now.
    pub fn guess(&self) -> Verdict {
        if let Some(v) = &self.verdict {
            return v.clone();
        }
        let [client, server] = [&self.sides[0].said, &self.sides[1].said];
        let half = self.said().and_then(|([asked, answered], on)| tls::judge(&asked, &answered, on).or_else(|| tls::half(&asked, on)));
        if let Some(v) = half {
            return v;
        }
        if let Some(what) = plain::guess(client, server, self.server.1, self.udp) {
            return Verdict { name: plain::host(client), ..Verdict::new(Open, what, "", Nobody) };
        }
        let ssh = ssh::looks_like(client) || ssh::looks_like(server);
        // later packets of a QUIC connection do not have the bit that the first ones have
        let late = self.udp && self.server.1 == 443 && client.first().or(server.first()).is_some_and(|b| b & 0xc0 == 0x40);
        let why = if self.started || self.udp && !late || self.esp {
            "This program does not know the protocol."
        } else {
            "The connection was already open when the recording started. It will be judged when it is opened again."
        };
        Verdict::new(Unknown, if ssh { "SSH" } else if late { "QUIC" } else { "" }, why, Nobody)
    }

    /// Nobody answered, or the two sides only checked that the other one is still there.
    pub fn empty(&self) -> bool {
        self.content < 2
    }

    pub fn judged(&self) -> bool {
        self.verdict.is_some()
    }

    /// The names in an answer of a name server.
    pub fn names(&self, s: &Segment) -> Option<(String, Vec<std::net::IpAddr>)> {
        (self.udp && s.from.1 == 53).then(|| plain::dns(s.data)).flatten()
    }
}
