#!/bin/bash
# Makes the recordings in this folder. The programs say themselves which key exchange they used, and their words
# are kept next to the recording, in the .txt files. The tests compare them with what the recording shows.
#
#   sudo ./record.sh local|web|wireguard
#
# Needs tcpdump, OpenSSL 3.5 or newer, OpenSSH 9.9 or newer and WireGuard. OLD_OPENSSL is one before 3.5.
OPENSSL=${OPENSSL:-openssl} OLD_OPENSSL=${OLD_OPENSSL:-/usr/bin/openssl} SSH=${SSH:-ssh} SSHD=${SSHD:-/usr/sbin/sshd}
SSH_KEYGEN=${SSH_KEYGEN:-ssh-keygen} TCPDUMP=${TCPDUMP:-tcpdump} WG=${WG:-wg}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; cd "$work"

record() { $PREFIX $TCPDUMP -Z root -i "$1" -U -w "$work/out.pcap" "$2" 2>/dev/null & recorder=$!; sleep 0.8; }
finish() { sleep 2; kill -INT $recorder; wait $recorder; cp out.pcap "$here/$1.pcap"; }
# the line about the version and the cipher, and the one about the key
words() { grep -aE "^New, |Negotiated TLS1.3 group|Temp Key" | tr '\n' '\t'; echo; }
client() { name=$1; shift; printf '%s\t' "$name"; (sleep 0.4) | timeout 8 "$@" 2>&1 | words; }

local_ones() {
  $OPENSSL req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 -subj /CN=server.test 2>/dev/null
  $OPENSSL dhparam -dsaparam -out dh.pem 2048 2>/dev/null
  $SSH_KEYGEN -q -t ed25519 -N '' -f host_key
  record lo "portrange 4400-4499 or port 2222"
  port=4400
  pair() { # name, options of the server, options of the client
    port=$((port + 1))
    sleep 9 | $OPENSSL s_server -accept 127.0.0.1:$port -cert cert.pem -key key.pem $2 >/dev/null 2>&1 &
    sleep 0.4
    client "$1.test" $OPENSSL s_client -connect 127.0.0.1:$port -servername "$1.test" $3
  }
  pair hybrid "-groups X25519MLKEM768" "-groups X25519MLKEM768:X25519"
  pair hybrid-p256 "-groups SecP256r1MLKEM768" "-groups SecP256r1MLKEM768"
  pair hybrid-p384 "-groups SecP384r1MLKEM1024" "-groups SecP384r1MLKEM1024"
  pair only-mlkem "-groups MLKEM768" "-groups MLKEM768"
  pair old-server "-groups X25519" "-groups X25519MLKEM768:X25519"
  pair old-client "" "-groups X25519"
  pair other-group "-groups P-384" "-groups X25519:P-384"
  pair other-group-hybrid "-groups X25519MLKEM768" "-groups X25519:X25519MLKEM768"
  pair tls12-server "-tls1_2" ""
  pair tls12-dhe "-tls1_2 -cipher DHE-RSA-AES128-GCM-SHA256 -dhparam dh.pem" ""
  pair tls12-rsa "-tls1_2 -cipher AES128-GCM-SHA256" ""
  pair tls12-client "" "-tls1_2 -groups P-256"
  pair tls12-no-encryption "-tls1_2 -cipher NULL-SHA256:@SECLEVEL=0" "-cipher NULL-SHA256:@SECLEVEL=0"
  pair tls12-psk "-tls1_2 -cipher PSK-AES128-GCM-SHA256 -psk 00112233445566778899aabbccddeeff" "-tls1_2 -psk 00112233445566778899aabbccddeeff"
  pair dtls12 "-dtls1_2 -groups P-256" "-dtls1_2"

  # mail starts in plain text and changes to encryption
  python3 - <<'P' &
import socket, ssl
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('cert.pem', 'key.pem')
s = socket.create_server(('127.0.0.1', 4480)); a, _ = s.accept()
a.sendall(b'220 mail.test ready\r\n'); a.recv(999); a.sendall(b'250-mail.test\r\n250 STARTTLS\r\n'); a.recv(999); a.sendall(b'220 go ahead\r\n')
t = c.wrap_socket(a, server_side=True); t.recv(99)
P
  sleep 0.6; client starttls.test $OPENSSL s_client -starttls smtp -connect 127.0.0.1:4480 -servername starttls.test

  cat > sshd_config <<C
Port 2222
ListenAddress 127.0.0.1
HostKey $work/host_key
PidFile none
C
  $SSHD_PREFIX $SSHD -D -e -f "$work/sshd_config" 2>/dev/null & server=$!; sleep 0.8
  for kex in mlkem768x25519-sha256 sntrup761x25519-sha512 curve25519-sha256 ecdh-sha2-nistp256; do
    printf 'ssh\t'
    timeout 5 $SSH -v -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
      -o KexAlgorithms=$kex 127.0.0.1 2>&1 | grep -a "kex: algorithm"
  done
  kill $server; finish local
}

web() {
  record "$(ip route show default | awk '{print $5; exit}')" "tcp port 443 or tcp port 80 or tcp port 587 or tcp port 22 or udp port 443 or udp port 53"
  for h in www.cloudflare.com www.google.com github.com en.wikipedia.org www.python.org www.debian.org; do
    client $h $OPENSSL s_client -connect $h:443 -servername $h
  done
  client pypi.org $OLD_OPENSSL s_client -connect pypi.org:443 -servername pypi.org
  client www.rust-lang.org $OPENSSL s_client -tls1_2 -connect www.rust-lang.org:443 -servername www.rust-lang.org
  client smtp.fastmail.com $OPENSSL s_client -starttls smtp -connect smtp.fastmail.com:587 -servername smtp.fastmail.com
  client cloudflare-quic.com $OPENSSL s_client -quic -alpn h3 -connect cloudflare-quic.com:443 -servername cloudflare-quic.com
  # the first web site there ever was, and it is still not encrypted
  curl -s -m 8 -o /dev/null -A curl http://info.cern.ch/ && printf 'info.cern.ch\tnot encrypted\n'
  python3 - <<'P'
import socket
for n in 'info.cern.ch', 'github.com':
    q = b'\x12\x34\x01\x00\x00\x01\0\0\0\0\0\0' + b''.join(bytes([len(p)]) + p.encode() for p in n.split('.')) + b'\0\0\1\0\1'
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4); s.sendto(q, ('1.1.1.1', 53)); s.recv(999)
P
  for kex in mlkem768x25519-sha256 curve25519-sha256; do
    printf 'github.com\t'
    timeout 8 $SSH -v -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o IdentityFile=/dev/null \
      -o KexAlgorithms=$kex git@github.com 2>&1 | grep -a "kex: algorithm"
  done
  finish web
}

wireguard() {
  for n in a b; do ip netns add rl-$n; $WG genkey > $n.key; done
  ip link add va netns rl-a type veth peer name vb netns rl-b
  side() { # this one, its address, the other one, its address
    ip -n rl-$1 addr add 10.9.0.$2/24 dev v$1; ip -n rl-$1 link set v$1 up; ip -n rl-$1 link add wg0 type wireguard
    ip netns exec rl-$1 $WG set wg0 listen-port 51820 private-key $1.key \
      peer "$($WG pubkey < $3.key)" allowed-ips 10.8.0.$4/32 endpoint 10.9.0.$4:51820
    ip -n rl-$1 addr add 10.8.0.$2/24 dev wg0; ip -n rl-$1 link set wg0 up
  }
  side a 1 b 2; side b 2 a 1
  PREFIX="ip netns exec rl-a" record va ""
  ip netns exec rl-a ping -c 3 -i 0.2 10.8.0.2 >/dev/null; finish wireguard
  ip netns del rl-a; ip netns del rl-b
}

case $1 in
  local) local_ones > "$here/local.txt" ;;
  web) web > "$here/web.txt" ;;
  wireguard) wireguard ;;
  *) sed -n 2,9p "$0"; exit 1 ;;
esac
