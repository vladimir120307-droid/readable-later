//! Linux: a raw socket shows all packets, and /proc shows whose they are.

use readable_later::{capture::Packet, Watch};
use std::collections::HashMap;
use std::ffi::CString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub fn allowed() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn ask(args: &[String]) -> Result<(), String> {
    Err(format!("Only the administrator may see the traffic of all programs. Start it with\n\n  sudo readable-later {}", args.join(" ")))
}

/// The interface that leads to the internet.
fn main_interface() -> Option<String> {
    let v4 = std::fs::read_to_string("/proc/net/route").ok()?;
    let found = v4.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>()).find(|w| w.get(1) == Some(&"00000000"));
    if let Some(w) = found {
        return Some(w[0].into());
    }
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
    let words = v6.lines().map(|l| l.split_whitespace().collect::<Vec<_>>());
    words.filter(|w| w.len() == 10 && w[0].bytes().all(|b| b == b'0') && w[1] == "00" && w[9] != "lo").map(|w| w[9].to_string()).next()
}

pub fn start(watch: Arc<Mutex<Watch>>, interface: Option<String>) -> Result<String, String> {
    let name = interface.or_else(main_interface).ok_or("There is no connection to the internet. Name an interface with --interface.")?;
    let c = CString::new(name.clone()).map_err(|_| "This name cannot be right.")?;
    let all = (libc::ETH_P_ALL as u16).to_be();
    let socket = unsafe {
        let index = libc::if_nametoindex(c.as_ptr());
        if index == 0 {
            return Err(format!("There is no interface {name}."));
        }
        let socket = libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, all as i32);
        let mut to: libc::sockaddr_ll = std::mem::zeroed();
        to.sll_family = libc::AF_PACKET as u16;
        to.sll_protocol = all;
        to.sll_ifindex = index as i32;
        let size = std::mem::size_of_val(&to) as u32;
        if socket < 0 || libc::bind(socket, (&raw const to).cast(), size) < 0 {
            return Err(format!("Cannot watch {name}: {}", std::io::Error::last_os_error()));
        }
        // room for bursts
        let room: i32 = 16 << 20;
        libc::setsockopt(socket, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&raw const room).cast(), 4);
        socket
    };
    let mut programs = Programs::default();
    watch.lock().unwrap().lookup = Some(Box::new(move |udp, address, port| programs.find(udp, address, port)));
    std::thread::spawn(move || {
        let mut data = vec![0u8; 1 << 16];
        loop {
            let n = unsafe { libc::recv(socket, data.as_mut_ptr().cast(), data.len(), 0) };
            if n > 0 {
                let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |t| t.as_secs_f64());
                // the socket hands over whatever follows the header of the network card
                if matches!(data[0] >> 4, 4 | 6) {
                    watch.lock().unwrap().packet(Packet { time, link: 101, data: &data[..n as usize], program: None });
                }
            }
        }
    });
    Ok(name)
}

pub fn open(address: &str) {
    // a browser should not run as administrator, so it is started as the user who typed sudo
    if let Ok(user) = std::env::var("SUDO_USER") {
        let command = ["-u", &user, "xdg-open", address];
        let quiet = std::process::Stdio::null;
        let _ = std::process::Command::new("sudo").args(command).stdin(quiet()).stdout(quiet()).stderr(quiet()).spawn();
    }
}

/// Which program has which port open.
#[derive(Default)]
pub struct Programs {
    /// UDP or not, port → addresses and the number of the socket.
    sockets: HashMap<(bool, u16), Vec<(IpAddr, u64)>>,
    owners: HashMap<u64, String>,
    read: Option<Instant>,
    /// When the lists may be read again. It takes a while on busy computers.
    next: Option<Instant>,
}

impl Programs {
    pub fn find(&mut self, udp: bool, address: IpAddr, port: u16) -> Option<String> {
        if port == 0 {
            return None;
        }
        // a port can belong to somebody else after a while
        let old = self.read.is_none_or(|t| t.elapsed().as_millis() > 500);
        let known = self.socket(udp, address, port).filter(|_| !old).and_then(|s| self.owners.get(&s));
        if known.is_some() {
            return known.cloned();
        }
        let now = Instant::now();
        if self.next.is_some_and(|t| now < t) {
            return None;
        }
        self.read_sockets();
        let socket = self.socket(udp, address, port);
        if let Some(socket) = socket.filter(|s| !self.owners.contains_key(s)) {
            self.read_owners(socket);
        }
        self.read = Some(now);
        self.next = Some(Instant::now() + 2 * now.elapsed());
        self.owners.get(&socket?).cloned()
    }

    fn socket(&self, udp: bool, address: IpAddr, port: u16) -> Option<u64> {
        let list = self.sockets.get(&(udp, port))?;
        list.iter().find(|s| s.0 == address).or_else(|| list.iter().find(|s| s.0.is_unspecified())).map(|s| s.1)
    }

    fn read_sockets(&mut self) {
        self.sockets.clear();
        for (file, udp) in [("tcp", false), ("tcp6", false), ("udp", true), ("udp6", true)] {
            let table = std::fs::read_to_string(format!("/proc/net/{file}")).unwrap_or_default();
            for w in table.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>()).filter(|w| w.len() > 9) {
                if let (Some((address, port)), Ok(number)) = (place(w[1]), w[9].parse()) {
                    self.sockets.entry((udp, port)).or_default().push((address, number));
                }
            }
        }
    }

    /// Goes through the programs until the owner of a socket is found. The newest programs come first.
    fn read_owners(&mut self, wanted: u64) {
        let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
        let mut numbers: Vec<u32> = all.filter_map(|p| p.file_name().to_str()?.parse().ok()).collect();
        numbers.sort_unstable_by(|a, b| b.cmp(a));
        for process in numbers.into_iter().map(|n| PathBuf::from(format!("/proc/{n}"))) {
            let mut name = None;
            for file in std::fs::read_dir(process.join("fd")).into_iter().flatten().flatten() {
                let link = std::fs::read_link(file.path()).unwrap_or_default();
                let number = link.to_str().and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok());
                if let Some(number) = number {
                    self.owners.insert(number, name.get_or_insert_with(|| self::name(&process)).clone());
                }
            }
            if self.owners.contains_key(&wanted) {
                return;
            }
        }
    }
}

/// The file name of a program. The name that a program gives itself can be another one in each of its threads.
fn name(process: &Path) -> String {
    let file = std::fs::read_link(process.join("exe")).ok().and_then(|f| Some(f.file_name()?.to_str()?.trim_end_matches(" (deleted)").to_string()));
    file.unwrap_or_else(|| std::fs::read_to_string(process.join("comm")).unwrap_or_default().trim().into())
}

/// An address as /proc/net writes it: groups of four bytes, each group backwards.
fn place(s: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = s.split_once(':')?;
    let words: Vec<u32> = (0..address.len() / 8).map(|i| u32::from_str_radix(&address[8 * i..8 * i + 8], 16).ok()).collect::<Option<_>>()?;
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let address = match bytes.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into(),
        16 => {
            let a = Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
            a.to_ipv4_mapped().map_or(a.into(), IpAddr::from)
        }
        _ => return None,
    };
    Some((address, u16::from_str_radix(port, 16).ok()?))
}
