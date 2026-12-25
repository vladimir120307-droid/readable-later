# readable-later

Shows which of your programs send traffic that a quantum computer can read later.

[![A letter in a thin envelope can be read once there is a quantum computer, a sealed one cannot](docs/later.gif)](https://vladimir120307-droid.github.io/readable-later/)

**[Try it with a recording in the browser](https://vladimir120307-droid.github.io/readable-later/)**, nothing is uploaded. Or [download](https://github.com/vladimir120307-droid/readable-later/releases/latest) the program and watch your own computer.

## Why

Whoever carries your traffic can also keep it. Encryption helps, but every encrypted connection starts by agreeing on a key, and the usual ways of doing that (X25519, P-256, RSA) can be undone by a large quantum computer. There is none yet. A recording waits.

A newer key exchange with ML-KEM withstands that. Browsers have used it since 2024, but it only works if the program and the server both know it, and no program tells you whether that was the case. NIST [deprecates the old ways after 2030 and disallows them after 2035](https://csrc.nist.gov/pubs/ir/8547/final).

## Watch your computer

- **Windows 11:** unpack [readable-later-windows.zip](https://github.com/vladimir120307-droid/readable-later/releases/latest) and start `readable-later.exe`. Windows asks for administrator rights, then the result opens in the browser.
- **Linux:** `sudo ./readable-later`

It installs nothing and needs no driver. It only looks at the packets that pass by, keeps nothing of their content and sends nothing anywhere. The page is served to this computer alone, at an address that nobody can guess.

```
$ sudo ./readable-later --seconds 60
Readable today, by everybody on the way: 2 kB (0%)
      2 kB  curl  example.com:80  HTTP
     152 B  systemd-timesyncd  91.189.91.157:123  NTP

Readable later, with a quantum computer: 562 kB (12%)
    554 kB  curl  github.com:443  TLS 1.3, X25519
            The program does not offer a key exchange that withstands quantum computers.
      7 kB  python3.12  en.wikipedia.org:443  TLS 1.3, X25519
            The program does not offer a key exchange that withstands quantum computers.

Sealed, not readable later either: 3.9 MB (87%)
    2.5 MB  curl  pypi.org:443  TLS 1.3, X25519MLKEM768
    1.4 MB  curl  www.cloudflare.com:443  TLS 1.3, X25519MLKEM768
     13 kB  openssl  cloudflare-quic.com:443  QUIC, X25519MLKEM768
      7 kB  ssh  140.82.121.3:22  SSH, mlkem768x25519-sha256
```

Run it on a Linux router with `--interface` and you see every device at home, by its address.

## Judge a recording

```
readable-later mail.pcap
sudo tcpdump -U -w - | readable-later -
```

It reads pcap and pcapng files of any size, `--json` prints everything for other programs. A recording from an Android phone made with [PCAPdroid](https://github.com/emanuele-f/PCAPdroid) even says which app it was, if “PCAPdroid extensions” are switched on in its settings.

## What it understands

| | |
| --- | --- |
| TLS 1.0 to 1.3 | also behind STARTTLS, web proxies, remote desktops and databases |
| QUIC, versions 1 and 2 | the first packets are encrypted with a key that everybody can work out, so it does |
| DTLS | video calls in the browser |
| SSH | |
| WireGuard, IPsec | IKEv2 with additional key exchanges (RFC 9370) and shared keys (RFC 8784) |
| Not encrypted | HTTP, DNS, SMTP, IMAP, POP3, FTP, Telnet, MQTT, Redis, PostgreSQL, SMB, SIP, NTP |

It also says who has to act: the program did not offer the new key exchange, or the server did not take it.

## How it was checked

- 33 real connections were recorded with OpenSSL 3.6 and OpenSSH 10.6, which print the key exchange they used. [The tests](tests/recordings.rs) compare their words with the verdict from the recording: they agree every time. Among them are hybrid, pure and old key exchanges, second tries, resumed connections and one without any encryption.
- The example packets in the standards of QUIC version 1 and 2.
- Real WireGuard and IPsec tunnels, with and without ML-KEM.
- Packets twice and in the wrong order, recordings that begin in the middle, and 3,600 randomly damaged ones, which must not stop it.

## What it cannot do

- It judges the outer envelope. Messengers with end-to-end encryption put a second one inside, which cannot be seen from outside.
- Connections that were open before you started it are unknown until they are opened again.
- WireGuard can have a preshared key, which withstands quantum computers. It cannot be seen either, so WireGuard counts as readable later.
- It judges whether a recording can be opened, not whether somebody could pretend to be the server. Certificates will need new signatures too, but that does not help anybody with old recordings.
- Sealed means: no attack is known today. Who talked to whom, when and how much stays visible in any case.
- On macOS it can only judge recordings.

## Build it

```
cargo build --release
```

The page needs the same code as WebAssembly:

```
cargo build --release --lib --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/readable_later.wasm page/
python -m http.server --directory page
```

As a library: `readable_later::read(&bytes)?.report().mail` is a list with sender, address, verdict and size.

MIT license. The typefaces are Libre Franklin and Courier Prime, both under the [SIL Open Font License](page/fonts/LICENSE).
