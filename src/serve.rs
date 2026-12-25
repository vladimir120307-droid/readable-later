//! Shows the page to the browser on this computer, and to nobody else.

use readable_later::Watch;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const FILES: [(&str, &str, &[u8]); 6] = [
    ("", "text/html; charset=utf-8", include_bytes!("../page/index.html")),
    ("page.css", "text/css", include_bytes!("../page/page.css")),
    ("page.js", "text/javascript", include_bytes!("../page/page.js")),
    ("fonts/text.woff2", "font/woff2", include_bytes!("../page/fonts/text.woff2")),
    ("fonts/typed.woff2", "font/woff2", include_bytes!("../page/fonts/typed.woff2")),
    ("fonts/typed-bold.woff2", "font/woff2", include_bytes!("../page/fonts/typed-bold.woff2")),
];

pub struct Server {
    listener: TcpListener,
    host: String,
    /// Part of the address. Other programs and web sites cannot guess it.
    key: String,
}

impl Server {
    pub fn new() -> Result<Server, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let host = listener.local_addr().map_err(|e| e.to_string())?.to_string();
        let random = || RandomState::new().build_hasher().finish();
        Ok(Server { listener, host, key: format!("{:016x}{:016x}", random(), random()) })
    }

    pub fn address(&self) -> String {
        format!("http://{}/{}/", self.host, self.key)
    }

    pub fn run(self, watch: Arc<Mutex<Watch>>) -> Result<(), String> {
        let (host, key) = (Arc::new(self.host), Arc::new(self.key));
        for stream in self.listener.incoming().flatten() {
            let (watch, host, key) = (watch.clone(), host.clone(), key.clone());
            std::thread::spawn(move || answer(stream, &watch, &host, &key));
        }
        Ok(())
    }
}

fn answer(mut stream: TcpStream, watch: &Mutex<Watch>, host: &str, key: &str) -> Option<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;
    let mut lines = BufReader::new(stream.try_clone().ok()?).lines();
    let first = lines.next()?.ok()?;
    let mut asked = "".to_string();
    for line in lines.take(100) {
        let line = line.ok()?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                asked = value.trim().into();
            }
        }
    }
    let path = first.strip_prefix("GET /")?.split(' ').next()?.strip_prefix(key).and_then(|p| p.strip_prefix('/'));
    let (kind, body): (&str, Vec<u8>) = match path {
        // a web site that points its own name at this computer would send that name
        _ if asked != host => ("", Vec::new()),
        Some("report") => ("application/json", watch.lock().ok()?.report().json().into()),
        Some(path) => match FILES.iter().find(|f| f.0 == path) {
            Some(("", kind, body)) => (kind, String::from_utf8_lossy(body).replacen("<html ", "<html data-live ", 1).into()),
            Some((_, kind, body)) => (kind, body.to_vec()),
            None => ("", Vec::new()),
        },
        None => ("", Vec::new()),
    };
    let status = if kind.is_empty() { "404 Not Found" } else { "200 OK" };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; img-src 'self' data:\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(&body).ok()
}
