//! Traffic without encryption, and the names in it.

use crate::bytes::Bytes;
use std::net::IpAddr;

/// Says what it is if the start of a conversation can be read.
pub fn guess(client: &[u8], server: &[u8], port: u16, datagrams: bool) -> Option<&'static str> {
    let has = |s: &[u8], what: &[u8]| s.windows(what.len()).take(64).any(|w| w == what);
    let begins = |s: &[u8], list: &[&str]| list.iter().any(|w| s.starts_with(w.as_bytes()));
    if datagrams {
        return if matches!(port, 53 | 5353 | 5355) && (dns(client).is_some() || dns(server).is_some()) {
            Some("DNS")
        } else if port == 123 {
            Some("NTP")
        } else if begins(client, &["INVITE ", "REGISTER ", "OPTIONS ", "SIP/2.0"]) {
            Some("SIP")
        } else {
            text(client).then_some("plain text")
        };
    }
    let web = ["GET ", "POST ", "PUT ", "HEAD ", "PATCH ", "DELETE ", "OPTIONS ", "PRI * HTTP/2"];
    Some(if begins(client, &web) || server.starts_with(b"HTTP/1.") {
        "HTTP"
    } else if server.starts_with(b"220") && begins(client, &["EHLO", "HELO", "ehlo", "helo"]) {
        "SMTP"
    } else if server.starts_with(b"220") && begins(client, &["USER", "AUTH"]) {
        "FTP"
    } else if server.starts_with(b"* OK") {
        "IMAP"
    } else if server.starts_with(b"+OK") {
        "POP3"
    } else if client.first() == Some(&0x10) && (has(client, b"\0\x04MQTT") || has(client, b"\0\x06MQIsdp")) {
        "MQTT"
    } else if client.starts_with(b"*") && has(client, b"\r\n$") {
        "Redis"
    } else if client.get(4..8) == Some(&[0, 3, 0, 0]) && has(client, b"user\0") {
        "PostgreSQL"
    } else if has(client, b"\xfeSMB") || has(client, b"\xffSMB") {
        // the first messages are never encrypted, the others can be
        if client.windows(4).any(|w| w == b"\xfdSMB") {
            return None;
        }
        "SMB"
    } else if port == 53 && client.get(2..).and_then(dns).is_some() {
        "DNS"
    } else if server.len() > 2 && server[0] == 0xff && (0xfb..=0xfe).contains(&server[1]) {
        "Telnet"
    } else if text(client) && (server.is_empty() || text(server)) || client.is_empty() && text(server) {
        "plain text"
    } else {
        return None;
    })
}

/// The name of the web server that a request asks for.
pub fn host(client: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(client.get(..client.len().min(2048))?).ok()?;
    let line = head.lines().skip(1).take_while(|l| !l.is_empty()).find(|l| l.get(..5).is_some_and(|n| n.eq_ignore_ascii_case("host:")))?;
    let name = line[5..].trim().split(':').next()?;
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic())).then(|| name.to_lowercase())
}

fn text(s: &[u8]) -> bool {
    let start = &s[..s.len().min(200)];
    start.len() >= 8 && start.iter().all(|b| matches!(b, b' '..=b'~' | b'\r' | b'\n' | b'\t'))
}

/// The question of a DNS message and the addresses in its answer.
pub fn dns(data: &[u8]) -> Option<(String, Vec<IpAddr>)> {
    let mut d = Bytes(data);
    d.take(2)?;
    let flags = d.number(2)?;
    let (questions, answers) = (d.number(2)?, d.number(2)?);
    d.take(4)?;
    if questions != 1 || flags & 0x7800 != 0 || answers > 100 {
        return None;
    }
    let mut name = Vec::new();
    loop {
        let label = d.part(1)?.0;
        if label.is_empty() {
            break;
        }
        if label.len() > 63 || !label.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        name.push(String::from_utf8_lossy(label).to_lowercase());
    }
    d.take(4)?;
    let mut found = Vec::new();
    for _ in 0..answers {
        // the name again, mostly as a pointer to the first one
        while let Some(length) = d.number(1) {
            match length {
                0 => break,
                0xc0.. => {
                    d.take(1)?;
                    break;
                }
                n => d.take(n)?,
            };
        }
        let Some(kind) = d.number(2) else { break };
        d.take(6)?;
        let value = d.part(2)?.0;
        match (kind, value.len()) {
            (1, 4) => found.push(<[u8; 4]>::try_from(value).unwrap().into()),
            (28, 16) => found.push(<[u8; 16]>::try_from(value).unwrap().into()),
            _ => {}
        }
    }
    Some((name.join("."), found))
}
