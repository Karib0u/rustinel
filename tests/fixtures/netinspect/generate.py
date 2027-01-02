#!/usr/bin/env python3
"""Regenerate handshakes.pcap from real clients and servers.

Each case runs a real client (OpenSSL, curl, OpenSSH, dig) against a server on
this machine through a local relay. The relay records the bytes of both directions, and this script writes
them as Ethernet frames of at most 1,514 bytes. So the payload is real, and
only the link, IP, TCP, and UDP headers are made here.

Usage: python3 generate.py /path/to/openssl
What each tool says about its own connection is the ground truth. It is printed
for the TLS cases, and written to handshakes.json for certificates and SSH.
"""

import hashlib
import http.server
import itertools
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading

OPENSSL = sys.argv[1] if len(sys.argv) > 1 else "openssl"
HERE = pathlib.Path(__file__).parent
MSS = 1460
SECLEVEL0 = "ALL:@SECLEVEL=0"

# A client that offers an ffdhe group gets that group instead of the server's
# own prime, so the 1024-bit case offers none.
# name, s_server arguments, client arguments ("curl" runs the system curl)
CASES = [
    ("tls13-hybrid", [], []),
    ("tls13-p256", [], ["-groups", "P-256"]),
    ("tls13-ffdhe2048", [], ["-groups", "ffdhe2048"]),
    ("tls13-retry", ["-groups", "P-384"], ["-groups", "X25519:P-384"]),
    ("tls12-ecdhe-p256", ["-tls1_2"], ["-groups", "P-256"]),
    ("tls12-dhe-2048", ["-tls1_2", "-dhparam", "dh2048.pem"], ["-cipher", "DHE-RSA-AES128-GCM-SHA256"]),
    ("tls12-dhe-1024", ["-tls1_2", "-dhparam", "dh1024.pem", "-cipher", SECLEVEL0], ["-groups", "P-256", "-cipher", "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0"]),
    ("tls12-rsa", ["-tls1_2", "-cipher", SECLEVEL0], ["-cipher", "AES128-SHA:@SECLEVEL=0"]),
    ("tls10", ["-tls1", "-cipher", SECLEVEL0], ["-tls1", "-cipher", SECLEVEL0]),
    ("refused", ["-tls1_3"], ["-tls1_2"]),
    ("curl", [], "curl"),
]


# name, key arguments, signature arguments, signed by the CA, validity
CERTIFICATES = [
    ("cert-rsa1024-expired", ["RSA", "-pkeyopt", "rsa_keygen_bits:1024"], ["-sha1"], False, ("20240101000000Z", "20250101000000Z")),
    ("cert-p256", ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"], ["-sha256"], False, ("20260101000000Z", "20280101000000Z")),
    ("cert-ed25519", ["ED25519"], [], False, ("20260101000000Z", "20280101000000Z")),
    ("cert-ca-p384", ["EC", "-pkeyopt", "ec_paramgen_curve:P-384"], ["-sha256"], True, ("20260101000000Z", "20280101000000Z")),
]

SSH_CASES = [
    ("ssh-default", []),
    ("ssh-group14", ["-oKexAlgorithms=diffie-hellman-group14-sha256", "-oCiphers=aes128-ctr", "-oMACs=hmac-sha2-256"]),
    ("ssh-gex", ["-oKexAlgorithms=diffie-hellman-group-exchange-sha256", "-oHostKeyAlgorithms=rsa-sha2-512"]),
    ("ssh-curve25519", ["-oKexAlgorithms=curve25519-sha256", "-oCiphers=aes256-gcm@openssh.com"]),
]


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def relay(listener, upstream_port, log):
    client, _ = listener.accept()
    server = socket.create_connection(("127.0.0.1", upstream_port))

    def pump(source, sink, side):
        try:
            while data := source.recv(65536):
                log.append((side, data))
                sink.sendall(data)
        except OSError:
            pass
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    back = threading.Thread(target=pump, args=(server, client, 1))
    back.start()
    pump(client, server, 0)
    back.join(5)
    client.close()
    server.close()


def through_relay(port, command, stdin=b""):
    """Run a client that is told to connect to the port it is given."""
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            threading.Event().wait(0.05)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    log = []
    thread = threading.Thread(target=relay, args=(listener, port, log))
    thread.start()
    done = subprocess.run(command(listener.getsockname()[1]), input=stdin, capture_output=True, timeout=20)
    thread.join(5)
    return log, (done.stdout + done.stderr).decode(errors="replace")


def tls(name, server_args, client_args, work):
    port = free_port()
    arguments = [OPENSSL, "s_server", "-accept", str(port), "-www", *server_args]
    if "-cert" not in server_args:
        arguments += ["-cert", "cert.pem", "-key", "key.pem"]
    weak = {**os.environ, "OPENSSL_CONF": str(work / "weak.cnf")}
    server = subprocess.Popen(
        arguments, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        # Without this, s_server refuses a small prime or key.
        env=weak if {"dh1024.pem", "cert-rsa1024-expired.pem"} & set(server_args) else None,
    )

    def command(front):
        if client_args == "curl":
            return ["/usr/bin/curl", "-sk", "--max-time", "5", "-v", "-o", "/dev/null",
                    "--connect-to", f"::127.0.0.1:{front}", f"https://{name}.example.test/"]
        return [OPENSSL, "s_client", "-connect", f"127.0.0.1:{front}", "-servername", f"{name}.example.test",
                "-alpn", "h2,http/1.1", *client_args]

    log, text = through_relay(port, command, b"Q\n")
    server.terminate()
    keep = ("New,", "Negotiated TLS1.3 group", "Peer Temp Key", "Server Temp Key", "* SSL connection", "Protocol")
    truth = [line.strip() for line in text.splitlines() if line.strip().startswith(keep)]
    print(f"{name}: {' | '.join(dict.fromkeys(truth)) or 'no handshake'}")
    return log


def make_certificate(name, key, signature, by_ca, validity, work):
    quiet = {"cwd": work, "check": True, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
             "env": {**os.environ, "OPENSSL_CONF": str(work / "weak.cnf")}}
    subprocess.run([OPENSSL, "genpkey", "-algorithm", *key, "-out", f"{name}.key"], **quiet)
    signer = ["-CA", "ca.pem", "-CAkey", "ca.key"] if by_ca else []
    subprocess.run([OPENSSL, "req", "-x509", "-new", "-config", "req.cnf", "-key", f"{name}.key", "-out", f"{name}.pem",
                    "-subj", f"/C=FR/O=Rustinel Test/CN={name}.example.test", "-not_before", validity[0],
                    "-not_after", validity[1], *signature, *signer], **quiet)
    text = subprocess.run([OPENSSL, "x509", "-in", f"{name}.pem", "-noout", "-serial", "-fingerprint", "-sha256",
                           "-dates", "-dateopt", "iso_8601", "-text"], cwd=work, capture_output=True, text=True, check=True).stdout
    find = lambda pattern: re.search(pattern, text, re.M).group(1)
    date = lambda value: value.replace(" ", "T")
    return {
        "serial": find(r"^serial=(\w+)"),
        "sha256": find(r"Fingerprint=([\w:]+)").replace(":", ""),
        "not_before": date(find(r"^notBefore=(.+)$")),
        "not_after": date(find(r"^notAfter=(.+)$")),
        "signature": find(r"Signature Algorithm: (\S+)"),
        "public_key": find(r"Public Key Algorithm: (\S+)"),
        "bits": (re.search(r"Public-Key: \((\d+) bit", text) or [None, None])[1],
        "self_signed": find(r"Issuer: (.+)$") == find(r"Subject: (.+)$"),
    }


def ssh(name, options, port):
    log, text = through_relay(port, lambda front: [
        "/usr/bin/ssh", "-vv", "-F", "/dev/null", "-p", str(front), "-oBatchMode=yes", "-oStrictHostKeyChecking=no",
        "-oUserKnownHostsFile=/dev/null", "-oIdentityFile=/dev/null", "-oIdentityAgent=none", *options, "nobody@127.0.0.1", "true"])
    find = lambda pattern: (re.search(pattern, text) or [None, None])[1]

    def proposal(title, direction):
        part = text.split(title, 1)[1]
        fields = ["KEX algorithms", f"ciphers {direction}", f"MACs {direction}", f"compression {direction}"]
        lists = [re.search(rf"debug2: {field}: (\S*)", part)[1] for field in fields]
        return lists[0], hashlib.md5(";".join(lists).encode()).hexdigest()

    client_kex, hassh = proposal("local client KEXINIT proposal", "ctos")
    server_kex, hassh_server = proposal("peer server KEXINIT proposal", "stoc")
    mac = find(r"kex: server->client cipher: \S+ MAC: (\S+)")
    return log, {
        "client": find(r"Local version string SSH-2.0-(.+)").strip(),
        "server": find(r"remote software version (.+)").strip(),
        "kex": find(r"kex: algorithm: (\S+)"),
        "host_key": find(r"kex: host key algorithm: (\S+)"),
        "cipher": find(r"kex: server->client cipher: (\S+)"),
        "mac": None if mac == "<implicit>" else mac,
        "dh_bits": find(r"bits set: \d+/(\d+)"),
        "client_kex": client_kex.split(","),
        "server_kex": server_kex.split(","),
        "hassh": hassh,
        "hassh_server": hassh_server,
    }


def ssh_cases(work):
    for kind, *bits in (("ed25519",), ("rsa", "-b", "2048")):
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-N", "", "-C", "", "-t", kind, *bits, "-f", str(work / f"host_{kind}")], check=True)
    port = free_port()
    (work / "sshd.cnf").write_text(
        f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {work}/host_ed25519\nHostKey {work}/host_rsa\nPidFile none\n"
        "KexAlgorithms +diffie-hellman-group14-sha256,diffie-hellman-group-exchange-sha256\n"
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\nUsePAM no\n")
    server = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", str(work / "sshd.cnf")], stderr=subprocess.DEVNULL)
    try:
        return {name: ssh(name, options, port) for name, options in SSH_CASES}
    finally:
        server.terminate()


def http_case():
    class Quiet(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log, _ = through_relay(server.server_port, lambda front: [
        "/usr/bin/curl", "-s", "--max-time", "5", "--connect-to", f"::127.0.0.1:{front}", "http://plain.example.test:8080/a"])
    server.shutdown()
    return log


def dns_case():
    """A dig query, and an answer of one CNAME and one address."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(10)
    log = []

    def answer():
        query, client = server.recvfrom(4096)
        end = query.index(b"\0", 12) + 5
        alias = b"\x04real" + b"\xc0\x10"
        response = query[:2] + b"\x81\x80\0\x01\0\x02\0\0\0\0" + query[12:end]
        response += b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(alias)) + alias
        response += struct.pack("!H", 0xC000 | (len(response) - len(alias))) + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 77])
        log.extend([(0, query), (1, response)])
        server.sendto(response, client)

    thread = threading.Thread(target=answer)
    thread.start()
    done = subprocess.run(["/usr/bin/dig", "@127.0.0.1", "-p", str(server.getsockname()[1]), "+short", "www.example.test", "A"],
                          capture_output=True, text=True, timeout=15)
    thread.join(5)
    print("dns:", " ".join(done.stdout.split()))
    return log


class Capture:
    def __init__(self):
        self.out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        self.time = 1_798_700_000_000_000

    def frame(self, side, port, number, transport):
        """Write one packet. `transport` makes the bytes after the IP header."""
        self.time += 100
        ends = [(bytes([10, 0, 0, 2]), 50000 + number), (bytes([192, 0, 2, 1]), port)]
        (src, sport), (dst, dport) = ends if side == 0 else reversed(ends)
        protocol, body = transport(sport, dport)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0x4000, 64, protocol, 0, src, dst)
        # Ethernet pads short frames to 60 bytes.
        data = (bytes(12) + b"\x08\x00" + ip + body).ljust(60, b"\0")
        self.out += struct.pack("<IIII", *divmod(self.time, 1_000_000), len(data), len(data)) + data

    def datagram(self, side, port, number, payload):
        self.frame(side, port, number, lambda s, d: (17, struct.pack("!HHHH", s, d, 8 + len(payload), 0) + payload))

    def segment(self, side, port, number, seq, ack, flags, payload=b""):
        self.frame(side, port, number, lambda s, d: (
            6, struct.pack("!HHIIBBHHH", s, d, seq, ack, 0x50, flags, 65535, 0, 0) + payload))

    def connection(self, number, log, port=443):
        seq = [1000, 9000]
        self.segment(0, port, number, seq[0], 0, 0x02)
        self.segment(1, port, number, seq[1], seq[0] + 1, 0x12)
        seq = [value + 1 for value in seq]
        for side, data in log:
            for at in range(0, len(data), MSS):
                part = data[at : at + MSS]
                self.segment(side, port, number, seq[side], seq[1 - side], 0x18, part)
                seq[side] += len(part)
        for side in (0, 1):
            self.segment(side, port, number, seq[side], seq[1 - side], 0x11)


def main():
    capture = Capture()
    truth = {"certificates": {}, "ssh": {}}
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        quiet = {"cwd": work, "check": True, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        (work / "weak.cnf").write_text(
            "openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nCipherString = ALL:@SECLEVEL=0\n"
        )
        (work / "req.cnf").write_text("[req]\ndistinguished_name = dn\n[dn]\n")
        for name, subject in (("cert", "/CN=example.test"), ("ca", "/O=Rustinel Test/CN=Test CA")):
            subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out",
                            f"{name}.pem", "-days", "2", "-subj", subject], **quiet)
        (work / "cert.key").rename(work / "key.pem")
        subprocess.run([OPENSSL, "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
                        "-out", "dh2048.pem"], **quiet)
        subprocess.run([OPENSSL, "dhparam", "-out", "dh1024.pem", "1024"], **quiet)

        numbers = itertools.count(1)
        for case in CASES:
            capture.connection(next(numbers), tls(*case, work))
        for name, *arguments in CERTIFICATES:
            truth["certificates"][name] = make_certificate(name, *arguments, work)
            server = ["-tls1_2", "-cert", f"{name}.pem", "-key", f"{name}.key", "-cipher", SECLEVEL0]
            if arguments[2]:
                server += ["-cert_chain", "ca.pem"]
            client = ["-cipher", SECLEVEL0, "-sigalgs", "RSA+SHA256:RSA+SHA1:ECDSA+SHA256:ECDSA+SHA384:ed25519"]
            capture.connection(next(numbers), tls(name, server, client, work))
        for name, (log, facts) in ssh_cases(work).items():
            truth["ssh"][name] = {**facts, "client_port": str(50000 + (number := next(numbers)))}
            capture.connection(number, log, 22)
    capture.connection(next(numbers), http_case(), 8080)
    number = next(numbers)
    for side, message in dns_case():
        capture.datagram(side, 53, number, message)
    (HERE / "handshakes.pcap").write_bytes(capture.out)
    (HERE / "handshakes.json").write_text(json.dumps(truth, indent=2) + "\n")
    print(len(capture.out), "bytes")


main()
