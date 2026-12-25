//! Adds up the connections and writes them down.

use crate::flow::Flow;
use crate::verdict::{Class, Verdict};
use crate::Watch;
use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;

/// All connections of one program to one server that are judged in the same way.
#[derive(Clone, Debug)]
pub struct Mail {
    /// The program if it is known, otherwise the address of the computer.
    pub from: String,
    pub to: String,
    pub port: u16,
    pub verdict: Verdict,
    pub bytes: usize,
    pub count: usize,
}

#[derive(Clone, Debug)]
pub struct Report {
    /// The most traffic comes first.
    pub mail: Vec<Mail>,
    pub packets: usize,
    pub seconds: f64,
    pub foreign: Option<u32>,
}

pub fn make<'a>(flows: impl Iterator<Item = &'a Flow> + Clone, names: &HashMap<IpAddr, String>, watch: &Watch) -> Report {
    // the packets of a tunnel do not say how their key was made, but the exchange before them does
    let mut tunnels: HashMap<(IpAddr, IpAddr), Verdict> = HashMap::new();
    for f in flows.clone().filter(|f| f.udp && matches!(f.server.1, 500 | 4500) && f.judged()) {
        tunnels.insert((f.client.0, f.server.0), f.guess());
        tunnels.insert((f.server.0, f.client.0), f.guess());
    }
    let mut sums: HashMap<(String, String, u16, Verdict), (usize, usize)> = HashMap::new();
    for f in flows.filter(|f| !f.empty()) {
        let mut verdict = f.guess();
        if verdict.class == Class::Unknown && (f.esp || f.udp && matches!(f.server.1, 500 | 4500)) {
            verdict = match tunnels.get(&(f.client.0, f.server.0)) {
                Some(v) => v.clone(),
                None => Verdict { how: "IPsec".into(), ..verdict },
            };
        }
        let from = f.program.clone().unwrap_or_else(|| f.client.0.to_string());
        let to = verdict.name.take().or_else(|| names.get(&f.server.0).cloned()).unwrap_or_else(|| f.server.0.to_string());
        let sum = sums.entry((from, to, f.server.1, verdict)).or_default();
        sum.0 += f.bytes;
        sum.1 += 1;
    }
    let mut mail: Vec<Mail> =
        sums.into_iter().map(|((from, to, port, verdict), (bytes, count))| Mail { from, to, port, verdict, bytes, count }).collect();
    mail.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| (&a.to, a.port, &a.from).cmp(&(&b.to, b.port, &b.from))));
    let seconds = watch.time.map_or(0.0, |t| t.1 - t.0);
    Report { mail, packets: watch.packets, seconds, foreign: watch.foreign }
}

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
    out + "\""
}

impl Report {
    /// Bytes per class: open, later, sealed, unknown.
    pub fn bytes(&self) -> [usize; 4] {
        let mut out = [0; 4];
        self.mail.iter().for_each(|m| out[m.verdict.class as usize] += m.bytes);
        out
    }

    pub fn json(&self) -> String {
        let mail: Vec<String> = (self.mail.iter())
            .map(|m| {
                format!(
                    "{{\"from\":{},\"to\":{},\"port\":{},\"class\":\"{}\",\"how\":{},\"why\":{},\"fault\":\"{}\",\"bytes\":{},\"count\":{}}}",
                    quoted(&m.from),
                    quoted(&m.to),
                    m.port,
                    m.verdict.class.word(),
                    quoted(&m.verdict.how),
                    quoted(&m.verdict.why),
                    m.verdict.fault.word(),
                    m.bytes,
                    m.count
                )
            })
            .collect();
        let [open, later, sealed, unknown] = self.bytes();
        let foreign = self.foreign.map_or("null".into(), |f| f.to_string());
        format!(
            "{{\"seconds\":{:.1},\"packets\":{},\"foreign\":{foreign},\"bytes\":{{\"open\":{open},\"later\":{later},\"sealed\":{sealed},\"unknown\":{unknown}}},\"mail\":[{}]}}",
            self.seconds,
            self.packets,
            mail.join(",\n")
        )
    }
}
