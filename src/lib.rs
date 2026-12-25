//! Tells which connections in a recording of network traffic can be read later, once there are large quantum
//! computers, which ones can be read by everybody today, and which ones are safe from both.

mod bytes;
pub mod capture;
mod flow;
mod ike;
mod packet;
mod plain;
mod quic;
mod report;
mod ssh;
mod tls;
pub mod verdict;

use capture::Packet;
use flow::Flow;
use packet::{Carrier, Place};
pub use report::{Mail, Report};
use std::collections::HashMap;
use std::net::IpAddr;

#[cfg(target_arch = "wasm32")]
mod page;

/// Finds the program that a connection belongs to: whether it is UDP, and the address and port on this side.
pub type Lookup = Box<dyn FnMut(bool, IpAddr, u16) -> Option<String> + Send>;

/// Watches traffic packet by packet.
#[derive(Default)]
pub struct Watch {
    flows: HashMap<(Place, Place, u8), Flow>,
    /// Connections whose addresses and ports were used again.
    done: Vec<Flow>,
    names: HashMap<IpAddr, String>,
    pub packets: usize,
    pub time: Option<(f64, f64)>,
    /// Kinds of recordings that cannot be read, by the numbers of tcpdump.org/linktypes.html.
    pub foreign: Option<u32>,
    pub lookup: Option<Lookup>,
}

impl Watch {
    pub fn packet(&mut self, p: Packet) {
        self.packets += 1;
        // some recordings do not say when
        if p.time > 0.0 {
            let (from, to) = self.time.unwrap_or((p.time, p.time));
            self.time = Some((from.min(p.time), to.max(p.time)));
        }
        let segment = match packet::read(p.link, p.data) {
            Ok(Some(s)) => s,
            Ok(None) => return,
            Err(link) => {
                self.foreign = Some(link);
                return;
            }
        };
        let kind = match segment.carrier {
            Carrier::Tcp { .. } => 6,
            Carrier::Udp => 17,
            Carrier::Esp => 50,
        };
        let (a, b) = (segment.from.min(segment.to), segment.from.max(segment.to));
        let again = matches!(segment.carrier, Carrier::Tcp { first: true, answer: false, .. });
        if again && self.flows.get(&(a, b, kind)).is_some_and(|f| f.judged()) {
            self.done.extend(self.flows.remove(&(a, b, kind)));
        }
        let flow = self.flows.entry((a, b, kind)).or_insert_with(|| Flow::new(&segment));
        flow.program = flow.program.take().or(p.program);
        if let (Some(find), None, 0..=50) = (&mut self.lookup, &flow.program, flow.asked) {
            flow.asked += 1;
            flow.program = [flow.client, flow.server].iter().find_map(|p| find(flow.udp, p.0, p.1));
        }
        flow.add(&segment);
        if let Some((name, places)) = flow.names(&segment) {
            self.names.extend(places.into_iter().map(|p| (p, name.clone())));
        }
    }

    pub fn report(&self) -> Report {
        report::make(self.flows.values().chain(&self.done), &self.names, self)
    }
}

/// Reads a whole recording.
pub fn read(data: &[u8]) -> Result<Watch, String> {
    let mut watch = Watch::default();
    capture::Capture::default().push(data, &mut |p| watch.packet(p))?;
    Ok(watch)
}
