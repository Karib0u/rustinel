# Test rules with replay

Record endpoint activity once, then replay it after every rule change.
Replay needs no privileges, runs on any platform, and always gives the same result for the same recording and rules.

[![A recording replayed with the demo rules, then with a candidate config that detects the reverse shell](images/replay.gif)](images/replay.gif)

## Record

1. Start a recording, preferably in a disposable VM:

    === "Linux and macOS"

        ```bash
        sudo rustinel capture --output ~/captures/session.ndjson
        ```

    === "Windows"

        In an elevated PowerShell:

        ```powershell
        rustinel capture --output $HOME\captures\session.ndjson
        ```

    Give the recording its own folder: Rustinel makes that folder readable by its owner only.

2. Run the activity you want to detect in another terminal, then press Ctrl-C.

## Replay

On Linux and macOS the recording belongs to root.
Take ownership, then replay it without `sudo`:

```bash
sudo chown -R "$USER" ~/captures
rustinel replay ~/captures/session.ndjson
```

Edit your rules and replay again.
A recording made on one platform replays on any other.

## Compare rule sets

Point a second config at the other rule folders, or save the alerts to compare them:

```bash
rustinel replay ~/captures/session.ndjson --config candidate.toml
rustinel replay ~/captures/session.ndjson --output results.ndjson
```

`--output` never overwrites.
Replay refuses an existing file, and an output that aliases the recording or its manifest, before it reads any event.
Pick a new name or remove the old report yourself.

## Replay a packet capture

Replay also reads `pcap` and `pcapng` files, in releases after 1.14.0:

```bash
sudo tcpdump -i any -s 0 -w traffic.pcap 'tcp or udp port 53 or udp port 443'
rustinel replay traffic.pcap
```

Keep `-s 0`: a shorter capture length cuts post-quantum handshakes, and replay warns when packets were cut.

| In the capture | Sigma logsource |
| --- | --- |
| TLS handshakes, and the client side of QUIC | `category: tls_handshake` |
| SSH handshakes | `category: ssh_handshake` |
| Cleartext HTTP/1.x requests, with the `Host` header as `DestinationHostname` | `category: network_connection` |
| DNS over UDP, queries and responses | `category: dns_query` |

Protocols are recognized from their first bytes, so the port does not matter, except for DNS.
Domain and IP indicators match `ServerName`, HTTP hosts, DNS names and answers, and every address.

```yaml
title: Weak Diffie-Hellman Prime
logsource:
    category: tls_handshake
detection:
    selection:
        TlsDhBits|lt: 2048
    condition: selection
```

A capture file does not say which platform it came from, so rules with a `product` apply only when it names the platform you replay on.
What a capture cannot show is in [Limitations](limitations.md#handshakes-and-packet-captures).

### TLS fields

| Field | Value |
| --- | --- |
| `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort` | The client, then the server |
| `ServerName` | The host name the client asked for |
| `TlsVersion`, `TlsCipher` | What the server chose, such as `TLS 1.2` and the IANA cipher suite name |
| `TlsGroup` | The negotiated key exchange group, such as `X25519MLKEM768`, `secp256r1`, or `ffdhe2048` |
| `TlsDhBits` | The prime size of a TLS 1.2 or older finite-field Diffie-Hellman exchange |
| `TlsPostQuantum` | `true` when the negotiated group includes a post-quantum algorithm |
| `TlsClientVersion`, `TlsOfferedGroups`, `TlsKeyShareGroups`, `TlsAlpn` | What the client offered |
| `Ja3`, `Ja3s`, `Ja4` | Client and server fingerprints |

The server certificate is readable with TLS 1.2 and older only:

| Field | Value |
| --- | --- |
| `TlsCertSubject`, `TlsCertIssuer` | Names, such as `C=FR, O=Example, CN=www.example.com` |
| `TlsCertSerial`, `TlsCertSha256` | Upper case hexadecimal |
| `TlsCertKeyAlgorithm`, `TlsCertKeyCurve`, `TlsCertKeyBits` | Such as `RSA` and `2048`, or `ECDSA`, `P-256`, and `256` |
| `TlsCertSignatureAlgorithm` | Such as `SHA256-RSA` or `ECDSA-SHA256` |
| `TlsCertNotBefore`, `TlsCertNotAfter` | Validity, such as `2026-01-01T00:00:00Z` |
| `TlsCertExpired` | `true` when it had expired at the time of the capture |
| `TlsCertSelfSigned` | `true` when the subject and the issuer are the same name |

### SSH fields

| Field | Value |
| --- | --- |
| `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort` | The client, then the server |
| `SshClientSoftware`, `SshServerSoftware` | Such as `OpenSSH_9.6p1 Ubuntu-3` |
| `SshClientProtocol`, `SshServerProtocol` | Such as `2.0` |
| `SshKex`, `SshHostKey`, `SshCipher` | The negotiated algorithms, by their SSH names |
| `SshMac` | The negotiated MAC, absent when the cipher authenticates by itself |
| `SshDhBits` | The prime size of a `diffie-hellman-*` key exchange |
| `SshPostQuantum` | `true` when the key exchange includes a post-quantum algorithm |
| `SshClientKexAlgorithms`, `SshServerKexAlgorithms`, `SshServerHostKeyAlgorithms`, `SshServerCiphers`, `SshServerMacs` | What each side supports |
| `Hassh`, `HasshServer` | Client and server fingerprints |

## What replay skips

- YARA and hash indicators, because a recording holds events, not files.
- Windows `Hashes`, `Imphash`, `Signed`, `Signature`, and `SignatureStatus`, see [Deferred pass](detection.md#deferred-pass).
- Active response: replay never kills processes.

Recordings contain command lines, paths, network destinations, and user names.
Handle them like the host's logs.
The file formats are in [Recordings](output.md#recordings).
