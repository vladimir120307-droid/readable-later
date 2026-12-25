//! Real recordings, compared with what the programs in them said about their connections.

use readable_later::capture::{Capture, Packet};
use readable_later::verdict::{Class::*, Fault, Fault::*};
use readable_later::{read, Mail, Watch};

const EXAMPLE: &str = "page/example.pcap";
const LOCAL: &str = "tests/recordings/local.pcap";
const ALL: [&str; 6] = [
    EXAMPLE,
    LOCAL,
    "tests/recordings/wireguard.pcap",
    "tests/recordings/ipsec-new.pcap",
    "tests/recordings/ipsec-old.pcap",
    "tests/recordings/ipsec-declined.pcap",
];

fn load(file: &str) -> Vec<u8> {
    std::fs::read(file).unwrap()
}

fn mail(file: &str) -> Vec<Mail> {
    read(&load(file)).unwrap().report().mail
}

/// The packets of a pcap file: time and content.
fn packets(file: &str) -> Vec<(f64, Vec<u8>)> {
    let mut out = Vec::new();
    Capture::default().push(&load(file), &mut |p| out.push((p.time, p.data.to_vec()))).unwrap();
    out
}

fn watch(packets: &[(f64, Vec<u8>)], link: u32) -> Watch {
    let mut watch = Watch::default();
    packets.iter().for_each(|(time, data)| watch.packet(Packet { time: *time, link, data, program: None }));
    watch
}

/// Everything about the connections except their size, in a fixed order.
fn verdicts(mail: &[Mail]) -> Vec<String> {
    let mut all: Vec<_> = mail.iter().map(|m| format!("{} {} {} {:?}", m.from, m.to, m.port, m.verdict)).collect();
    all.sort();
    all
}

/// Finds the key exchange in a line of OpenSSL or OpenSSH.
fn key_exchange(words: &str) -> Option<String> {
    let after = |mark: &str| words.split(mark).nth(1).map(|w| w.split(['\t', '\r']).next().unwrap().trim());
    if let Some(name) = after("group: ").or(after("algorithm: ")) {
        return Some(name.into());
    }
    let key = after("Temp Key: ")?;
    Some(match key.split(", ").collect::<Vec<_>>()[..] {
        ["ECDH", "prime256v1", _] => "P-256".into(),
        ["ECDH", "secp384r1", _] => "P-384".into(),
        ["DH", bits] => format!("DH-{}", bits.trim_end_matches(" bits")),
        [name, _] => name.into(),
        _ => panic!("{key}"),
    })
}

#[test]
fn agrees_with_the_programs_themselves() {
    let mut checked = 0;
    for (recording, words) in [(LOCAL, "tests/recordings/local.txt"), (EXAMPLE, "tests/recordings/web.txt")] {
        let mail = mail(recording);
        for line in std::fs::read_to_string(words).unwrap().lines() {
            let name = line.split('\t').next().unwrap();
            let ssh = line.contains("kex:");
            let here: Vec<_> = mail.iter().filter(|m| if ssh { m.verdict.how.starts_with("SSH") } else { m.to == name }).collect();
            assert!(!here.is_empty(), "{line}: not found");
            if line.contains("not encrypted") || line.contains("Cipher is NULL") {
                assert!(here.iter().any(|m| m.verdict.class == Open), "{line}: {here:?}");
            } else if let Some(name) = key_exchange(line) {
                let class = if ["mlkem", "sntrup"].iter().any(|k| name.to_lowercase().contains(k)) { Sealed } else { Later };
                let version = line.split("New, TLSv").nth(1).map_or("SSH", |v| &v[..3]);
                let same = |m: &&&Mail| m.verdict.class == class && m.verdict.how.ends_with(&format!(", {name}")) && m.verdict.how.contains(version);
                assert!(here.iter().find(same).is_some(), "{line}: {here:?}");
            } else if line.contains("Cipher is PSK") {
                assert_eq!((here[0].verdict.class, here[0].verdict.how.as_str()), (Sealed, "TLS 1.2, PSK"));
            } else if name.contains("quic") {
                assert_eq!(here[0].verdict.how, "QUIC, X25519MLKEM768");
            } else {
                assert_eq!((here[0].verdict.class, here[0].verdict.how.as_str()), (Later, "TLS 1.2, RSA"), "{line}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 33);
}

#[test]
fn says_who_is_behind() {
    let mail = mail(LOCAL);
    let fault = |name: &str| -> Fault { mail.iter().find(|m| m.to == format!("{name}.test")).unwrap().verdict.fault };
    assert_eq!(["hybrid", "old-server", "tls12-server", "tls12-rsa", "tls12-no-encryption"].map(fault), [Nobody, Server, Server, Server, Server]);
    assert_eq!(["old-client", "other-group", "tls12-client", "dtls12"].map(fault), [Client; 4]);
}

#[test]
fn tunnels() {
    let all = |file: &str| mail(file).into_iter().map(|m| (m.verdict.class, m.verdict.how, m.verdict.fault)).collect::<Vec<_>>();
    assert_eq!(all(ALL[2]), [(Later, "WireGuard, X25519".into(), Nobody)]);
    assert_eq!(all(ALL[3]), [(Sealed, "IPsec, X25519 + ML-KEM-768".into(), Nobody)]);
    // the exchange, its second half on another port, and the packets of the tunnel
    assert_eq!(all(ALL[4]), vec![(Later, "IPsec, X25519".to_string(), Client); 3]);
    assert_eq!(all(ALL[5]), vec![(Later, "IPsec, X25519".to_string(), Server); 3]);
}

/// A datagram in an IPv4 packet.
fn datagram(from: ([u8; 4], u16), to: ([u8; 4], u16), data: &[u8]) -> Vec<u8> {
    let size = (28 + data.len() as u16).to_be_bytes();
    let length = (8 + data.len() as u16).to_be_bytes();
    [&[0x45, 0, size[0], size[1], 0, 0, 0, 0, 64, 17, 0, 0], &from.0[..], &to.0, &from.1.to_be_bytes(), &to.1.to_be_bytes(), &length, &[0, 0], data].concat()
}

/// The example packets in the standards of both versions of QUIC.
#[test]
fn quic_examples_of_the_standards() {
    for version in ["rfc9001", "rfc9369"] {
        let hex = |side: &str| -> Vec<u8> {
            let digits: String = std::fs::read_to_string(format!("tests/rfc/{version}-{side}.hex")).unwrap().split_whitespace().collect();
            (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap()).collect()
        };
        let (a, b) = (([10, 0, 0, 1], 50000), ([10, 0, 0, 2], 443));
        let mail = watch(&[(1.0, datagram(a, b, &hex("client"))), (1.1, datagram(b, a, &hex("server")))], 101).report().mail;
        assert_eq!(mail.len(), 1);
        assert_eq!((mail[0].to.as_str(), mail[0].verdict.how.as_str(), mail[0].verdict.class), ("example.com", "QUIC, X25519", Later), "{version}");
    }
}

/// A server on a high port, so that the first guess about who is who is wrong.
#[test]
fn finds_out_who_opened_the_connection() {
    let hex: String = std::fs::read_to_string("tests/rfc/rfc9001-client.hex").unwrap().split_whitespace().collect();
    let hello: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let (a, b) = (([10, 0, 0, 1], 443), ([10, 0, 0, 2], 50000));
    let mail = watch(&[(1.0, datagram(a, b, &hello))], 101).report().mail;
    assert_eq!((mail[0].from.as_str(), mail[0].to.as_str(), mail[0].port), ("10.0.0.1", "example.com", 50000));
}

/// The recording began after the question of the client. The answer still says what was agreed on.
#[test]
fn half_a_conversation_is_enough() {
    let from_the_server = |p: &(f64, Vec<u8>)| p.1[23] == 6 && p.1[34..36] == [443u16.to_be_bytes()].concat();
    let half: Vec<_> = packets(EXAMPLE).into_iter().filter(from_the_server).collect();
    let mail = watch(&half, 1).report().mail;
    let mut how: Vec<_> = mail.iter().map(|m| (m.verdict.how.as_str(), m.verdict.class, m.verdict.fault)).collect();
    how.sort_by_key(|h| h.0);
    let sealed = ("TLS 1.3, X25519MLKEM768", Sealed, Nobody);
    assert_eq!(how, [("TLS 1.2, X25519", Later, Nobody), ("TLS 1.3, X25519", Later, Nobody), ("TLS 1.3, X25519", Later, Nobody), sealed, sealed, sealed, sealed, sealed]);
}

#[test]
fn takes_a_recording_in_pieces_of_any_size() {
    let data = load(EXAMPLE);
    let whole = read(&data).unwrap().report().json();
    for size in [1, 7, 1000, 65536] {
        let (mut capture, mut watch) = (Capture::default(), Watch::default());
        data.chunks(size).for_each(|c| capture.push(c, &mut |p| watch.packet(p)).unwrap());
        assert_eq!(watch.report().json(), whole, "pieces of {size}");
    }
}

/// Packets that arrive twice or in the wrong order.
#[test]
fn does_not_need_the_right_order() {
    for file in [EXAMPLE, LOCAL] {
        let right = packets(file);
        let mut wrong = Vec::new();
        for four in right.chunks(4) {
            // the very first packet of a connection stays in front, as it does on a real line
            let first = |p: &&(f64, Vec<u8>)| p.1[23] == 6 && p.1[47] & 2 != 0;
            wrong.extend(four.iter().filter(first).cloned());
            wrong.extend(four.iter().rev().filter(|p| !first(p)).flat_map(|p| [p.clone(), p.clone()]));
        }
        assert_eq!(verdicts(&watch(&wrong, 1).report().mail), verdicts(&watch(&right, 1).report().mail), "{file}");
    }
}

/// The same recording as pcapng, with the notes of PCAPdroid if there is an app.
fn pcapng(packets: &[(f64, Vec<u8>)], big: bool, app: Option<&str>) -> Vec<u8> {
    let four = |n: u32| if big { n.to_be_bytes() } else { n.to_le_bytes() };
    let two = |n: u16| if big { n.to_be_bytes() } else { n.to_le_bytes() };
    let block = |kind: u32, body: &[u8]| {
        let fill = vec![0; body.len().next_multiple_of(4) - body.len()];
        let length = four((12 + body.len() + fill.len()) as u32);
        [&four(kind), &length, body, &fill, &length].concat()
    };
    let mut out = block(0x0a0d0d0a, &[&four(0x1a2b3c4d)[..], &two(1), &two(0), &[255; 8]].concat());
    // nanoseconds
    out.extend(block(1, &[&two(1)[..], &two(0), &four(0), &two(9), &two(1), &[9, 0, 0, 0], &[0; 4]].concat()));
    if let Some(app) = app {
        let package = "org.example.app";
        out.extend(block(0xbad, &[&four(62652)[..], &two(1), &[1, 0], &four(10123), &[package.len() as u8, app.len() as u8], package.as_bytes(), app.as_bytes()].concat()));
    }
    for (time, data) in packets {
        let ticks = (time * 1e9) as u64;
        let mut body = [four(0), four((ticks >> 32) as u32), four(ticks as u32), four(data.len() as u32), four(data.len() as u32)].concat();
        body.extend(data);
        body.resize(body.len().next_multiple_of(4), 0);
        if app.is_some() {
            body.extend([&two(1)[..], &two(7), b"u-10123\0", &[0; 4]].concat());
        }
        out.extend(block(6, &body));
    }
    out
}

#[test]
fn reads_pcapng() {
    let old = read(&load(LOCAL)).unwrap().report();
    for big in [false, true] {
        let new = read(&pcapng(&packets(LOCAL), big, None)).unwrap().report();
        assert_eq!(verdicts(&new.mail), verdicts(&old.mail));
        assert!((new.seconds - old.seconds).abs() < 0.01, "{} {}", new.seconds, old.seconds);
    }
}

#[test]
fn knows_the_apps_of_android() {
    let some = &packets(EXAMPLE)[..60];
    let senders = |w: Watch| w.report().mail.into_iter().map(|m| m.from).collect::<Vec<_>>();
    assert!(senders(read(&pcapng(some, false, Some("Заметки"))).unwrap()).iter().all(|s| s == "Заметки"));
    // the older way: behind the packet, and long names are cut
    let app = |name: &str| {
        let mut name = name.as_bytes()[..name.len().min(20)].to_vec();
        name.resize(20, 0);
        [&[1, 7, 0x20, 0x21, 0, 0, 0x27, 0x8b][..], &name, &[0; 4]].concat()
    };
    for (name, shown) in [("Notes", "Notes"), ("Почта и календарь", "Почта и кал"), ("ab Почта и календарь", "ab Почта и к")] {
        let marked: Vec<_> = some.iter().map(|(time, data)| (*time, [data, &app(name)[..]].concat())).collect();
        let mut file = load(EXAMPLE)[..24].to_vec();
        for (time, data) in &marked {
            let length = (data.len() as u32).to_le_bytes();
            file.extend([(*time as u32).to_le_bytes(), [0; 4], length, length].concat());
            file.extend(data);
        }
        assert!(senders(read(&file).unwrap()).iter().all(|s| s == shown), "{name}");
    }
}

#[test]
fn says_what_is_wrong_with_a_file() {
    let wrong = |data: &[u8]| read(data).err().unwrap();
    assert!(wrong(b"This is just some text, not a recording.").contains("pcap or pcapng"));
    assert!(wrong(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).contains("gzip"));
    // a kind of network that is not known: Bluetooth
    let mut bluetooth = load(EXAMPLE);
    bluetooth[20] = 187;
    let report = read(&bluetooth).unwrap().report();
    assert_eq!((report.foreign, report.mail.len()), (Some(187), 0));
}

/// Recordings come from networks, and anybody can send anything there. Nothing may stop the program.
#[test]
fn survives_damaged_packets() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 16) as usize % below
    };
    for file in ALL {
        let link = load(file)[20] as u32;
        let good = packets(file);
        for _ in 0..if cfg!(debug_assertions) { 30 } else { 300 } {
            let mut bad = good.clone();
            for _ in 0..1 + bad.len() / 4 {
                let which = random(bad.len());
                let data = &mut bad[which].1;
                match random(4) {
                    0 => data.truncate(random(data.len() + 1)),
                    1 => data.extend(vec![random(256) as u8; random(50)]),
                    // mostly in the headers and at the start of the handshake
                    _ => (0..1 + random(4)).for_each(|_| {
                        if !data.is_empty() {
                            let reach = if random(3) == 0 { 2000 } else { 160 };
                            let at = random(data.len().min(reach));
                            data[at] = [0, 1, 127, 128, 255, random(256) as u8][random(6)];
                        }
                    }),
                }
            }
            watch(&bad, link).report().json();
        }
        let whole = load(file);
        for _ in 0..if cfg!(debug_assertions) { 30 } else { 300 } {
            let mut bad = whole.clone();
            (0..1 + random(20)).for_each(|_| bad[random(whole.len())] = random(256) as u8);
            if let Ok(w) = read(&bad) {
                w.report().json();
            }
        }
    }
}
