//! `readable-later` watches this computer, `readable-later FILE` judges a recording.

#[cfg_attr(windows, path = "live/windows.rs")]
#[cfg_attr(target_os = "linux", path = "live/linux.rs")]
#[cfg_attr(not(any(windows, target_os = "linux")), path = "live/none.rs")]
mod live;
mod serve;

use readable_later::{capture::Capture, verdict::Class, Report, Watch};
use std::io::Read;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HELP: &str = "\
Shows which of your programs send mail that a quantum computer can open later.

  readable-later                 watch this computer and show the result in the browser
  readable-later --seconds 60    watch for a minute, then print the result
  readable-later FILE...         judge recordings (pcap or pcapng), - reads from a pipe

  --json                         print JSON
  --interface NAME               watch this network interface instead of the main one (Linux)";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let (mut json, mut seconds, mut interface, mut files) = (false, None, None, Vec::new());
    let mut rest = args.clone().into_iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--json" => json = true,
            "--seconds" => seconds = Some(rest.next().and_then(|n| n.parse().ok()).ok_or("--seconds needs a number")?),
            "--interface" => interface = Some(rest.next().ok_or("--interface needs a name")?),
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(());
            }
            _ if a.starts_with("--") => return Err(format!("{a} is not known.\n\n{HELP}")),
            _ => files.push(a),
        }
    }
    let show = |r: &Report| println!("{}", if json { r.json() } else { table(r) });
    if !files.is_empty() {
        let mut watch = Watch::default();
        for f in &files {
            read(f, &mut watch).map_err(|e| format!("{f}: {e}"))?;
        }
        show(&watch.report());
        return Ok(());
    }
    if !live::allowed() {
        return live::ask(&args);
    }
    let watch = Arc::new(Mutex::new(Watch::default()));
    let name = live::start(watch.clone(), interface)?;
    if let Some(seconds) = seconds {
        eprintln!("Watching {name} for {seconds} seconds.");
        std::thread::sleep(Duration::from_secs(seconds));
        show(&watch.lock().unwrap().report());
        return Ok(());
    }
    let server = serve::Server::new()?;
    println!("Watching {name}. The result is at\n\n  {}\n\nClose this window or press Ctrl+C to stop.", server.address());
    live::open(&server.address());
    server.run(watch)
}

fn read(file: &str, watch: &mut Watch) -> Result<(), String> {
    let mut from: Box<dyn Read> = if file == "-" {
        Box::new(std::io::stdin().lock())
    } else {
        Box::new(std::fs::File::open(file).map_err(|e| e.to_string())?)
    };
    let mut capture = Capture::default();
    let mut piece = vec![0; 1 << 16];
    loop {
        let n = from.read(&mut piece).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        capture.push(&piece[..n], &mut |p| watch.packet(p))?;
    }
}

fn size(bytes: usize) -> String {
    match bytes as f64 {
        b if b < 1e3 => format!("{b:.0} B"),
        b if b < 1e6 => format!("{:.0} kB", b / 1e3),
        b if b < 1e9 => format!("{:.1} MB", b / 1e6),
        b => format!("{:.2} GB", b / 1e9),
    }
}

/// The report for a terminal.
fn table(r: &Report) -> String {
    let mut out = String::new();
    let bytes = r.bytes();
    let all = bytes.iter().sum::<usize>().max(1);
    for (class, title) in [
        (Class::Open, "Readable today, by everybody on the way"),
        (Class::Later, "Readable later, with a quantum computer"),
        (Class::Sealed, "Sealed, not readable later either"),
        (Class::Unknown, "Unknown"),
    ] {
        let mail: Vec<_> = r.mail.iter().filter(|m| m.verdict.class == class).collect();
        if mail.is_empty() {
            continue;
        }
        let sum = bytes[class as usize];
        out += &format!("{title}: {} ({:.0}%)\n", size(sum), 100.0 * sum as f64 / all as f64);
        for m in &mail {
            let from = if m.from == m.to { String::new() } else { format!("{}  ", m.from) };
            out += &format!("{:>10}  {from}{}:{}  {}\n", size(m.bytes), m.to, m.port, m.verdict.how);
            if !m.verdict.why.is_empty() {
                out += &format!("{:>10}  {}\n", "", m.verdict.why);
            }
        }
        out.push('\n');
    }
    if let Some(link) = r.foreign {
        out += &format!("Some packets could not be read. Their kind is number {link} in https://www.tcpdump.org/linktypes.html\n");
    }
    if out.is_empty() { "No traffic.".into() } else { out.trim_end().into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn knows_which_program_it_is() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let datagrams = UdpSocket::bind("0.0.0.0:0").unwrap();
        for (udp, port) in [(false, stream.local_addr().unwrap().port()), (true, datagrams.local_addr().unwrap().port())] {
            let name = live::Programs::default().find(udp, [127, 0, 0, 1].into(), port).unwrap();
            assert!(name.starts_with("readable_later"), "{name}");
        }
    }

    #[test]
    fn shows_the_page_only_to_those_who_know_its_address() {
        let server = serve::Server::new().unwrap();
        let address = server.address();
        let (host, key) = address.strip_prefix("http://").unwrap().trim_end_matches('/').split_once('/').unwrap();
        let (host, key) = (host.to_string(), key.to_string());
        std::thread::spawn(|| server.run(Default::default()));
        let get = |path: String, name: &str| {
            let mut s = TcpStream::connect(&host).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: {name}\r\n\r\n").unwrap();
            let mut all = String::new();
            s.read_to_string(&mut all).unwrap();
            all
        };
        let page = get(format!("/{key}/"), &host);
        assert!(page.starts_with("HTTP/1.1 200") && page.contains("<html data-live"));
        assert!(get(format!("/{key}/report"), &host).contains("\"mail\":[]"));
        for (path, name) in [("/".into(), host.as_str()), ("/report".into(), &host), (format!("/{key}/report"), "evil.example"), (format!("/{key}/../key"), &host)] {
            assert!(get(path, name).starts_with("HTTP/1.1 404"));
        }
    }
}
