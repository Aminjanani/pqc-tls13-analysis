# Practical Analysis of Post-Quantum Key Exchange in TLS 1.3

## 1. Project Overview

In this project, we compare two TLS 1.3 connections:

- **Classical key exchange:** `X25519`
- **Hybrid post-quantum key exchange:** `X25519MLKEM768`, which combines X25519 with ML-KEM-768

We use OpenSSL to establish the TLS connections and Wireshark to inspect the handshakes and compare the two key-exchange groups. We also use a Python script to repeat each test, capture the traffic, and measure the handshake times.

## 2. What We Compare

We compare the two scenarios using these measurements:

- The negotiated TLS key-exchange group.
- The client and server key-share sizes.
- The time from Client Hello to Server Hello.
- The time from Client Hello to Client Finished.

The benchmark script also measures the time from Client Hello to Server Finished. In our captures, Server Hello and Server Finished appear in the same frame. Wireshark assigns a timestamp to each frame, not to each individual TLS handshake message. As a result, the Client Hello-to-Server Hello and Client Hello-to-Server Finished measurements have the same value. We therefore use the time from Client Hello to Server Hello and the time from Client Hello to Client Finished as our main timing measurements.

## 3. Project Scope

We use a hybrid post-quantum key exchange, but this does not make every part of TLS post-quantum.

- The server certificate uses classical ECDSA with the P-256 curve.
- The TLS cipher suite is `TLS_AES_128_GCM_SHA256` in both tests.
- ML-KEM-768 is used as part of the key exchange. It does not directly encrypt application data.
- Our tests show how the two key-exchange groups behave in a local environment. They do not measure Internet latency or prove the security of either algorithm.

## 4. System Architecture

```mermaid

flowchart TD
    C["OpenSSL Client"]
    S["OpenSSL Server"]

    L["TCP Loopback<br/>127.0.0.1:4433"]

    D["Packet Capture<br/>Npcap + Dumpcap"]
    P["PCAPNG File"]
    K["TLS Key Log<br/>.keys"]

    T["TShark<br/>TLS Analysis"]
    PY["Python Benchmark Script"]
    R["CSV Results"]

    C <-->|TLS 1.3 over TCP| L
    L <-->|TCP Connection| S

    L -.->|Observed Packets| D
    D -->|Writes Captured Packets| P

    C -->|Exports Session Secrets| K

    P -->|Captured Packets| T
    K -->|Decryption Secrets| T

    T -->|Extracted Timestamps| PY
    PY -->|Calculates Statistics| R

    P -.->|Manual Inspection| W["Wireshark GUI"]

    classDef blue fill:#EAF2FF,stroke:#2563EB,color:#1E3A8A,stroke-width:1.5px;
    class C,S,L,D,P,K,T,PY,R,W blue;
```

For local connections, we capture traffic on the **Adapter for loopback traffic capture** interface in Wireshark (the Npcap Loopback Adapter).

## 5. Project Structure

This is the current project structure, including the files created by the manual tests and the automated benchmark:

```text
PQC_Analysis/
├── README.md
├── server.crt
├── server.key
├── captures/
│   ├── classical/
│   │   ├── classical-x25519-100-trials.pcapng
│   │   └── classical.keys
│   └── hybrid/
│       ├── hybrid-x25519mlkem768-100-trials.pcapng
│       └── hybrid.keys
├── logs/
│   ├── classical/
│   │   ├── dumpcap.log
│   │   └── server.log
│   └── hybrid/
│       ├── dumpcap.log
│       └── server.log
├── results/
│   └── benchmark/
│       ├── summary.csv
│       ├── classical/
│       │   └── trials.csv
│       └── hybrid/
│           └── trials.csv
└── scripts/
    └── python/
        └── run_benchmark.py
```

We keep `server.key` and the `.keys` files locally and do not upload them to the repository since they contain private-key or session-secret information.

## 6. Requirements

The project requires:

- OpenSSL 4.1 with TLS 1.3 and `X25519MLKEM768` support.
- Wireshark 5.0 with Npcap.
- Python 3.10 or later.
- `dumpcap.exe` and `tshark.exe` from the Wireshark installation.

Check the installed tools in PowerShell:

```powershell
openssl version
openssl list -tls1_3 -tls-groups | findstr /i "X25519MLKEM768"
dumpcap -v
tshark -v
dumpcap -D
```

The Loopback Adapter appears in the output of `dumpcap -D`. The benchmark script can detect it automatically. You can also pass its interface number with `--interface`.

## 7. Create the Test Certificate

Run this command once from the project folder. It creates a self-signed certificate for the local test server using an ECDSA P-256 key:

```powershell
openssl req -x509 -newkey ec `
  -pkeyopt ec_paramgen_curve:P-256 `
  -noenc `
  -keyout .\server.key `
  -out .\server.crt `
  -days 365 `
  -subj "/CN=localhost" `
  -addext "keyUsage=critical,digitalSignature" `
  -addext "extendedKeyUsage=serverAuth" `
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

The client uses `-CAfile .\server.crt` to trust this certificate and `-verify_hostname localhost` to check its name. Use this certificate and private key only for the local test.

## 8. Manual TLS Tests

We use the same certificate, address, port, and cipher suite in both tests. Only the key-exchange group changes.

### 8.1 Test A — Classical X25519

**Terminal 1 — Start the server:**

```powershell
openssl s_server -accept 127.0.0.1:4433 `
  -4 `
  -cert .\server.crt `
  -key .\server.key `
  -tls1_3 `
  -groups X25519 `
  -ciphersuites TLS_AES_128_GCM_SHA256 `
  -www `
  -brief
```

**Terminal 2 — Start the client:**

```powershell
openssl s_client -connect 127.0.0.1:4433 `
  -servername localhost `
  -tls1_3 `
  -groups X25519 `
  -ciphersuites TLS_AES_128_GCM_SHA256 `
  -CAfile .\server.crt `
  -verify 1 `
  -verify_return_error `
  -verify_hostname localhost `
  -keylogfile .\captures\classical\classical.keys `
  -brief `
  -ign_eof
```

### 8.2 Test B — Hybrid X25519MLKEM768

Stop the first server with `Ctrl+C` before starting the next test.

**Terminal 1 — Start the server:**

```powershell
openssl s_server -accept 127.0.0.1:4433 `
  -4 `
  -cert .\server.crt `
  -key .\server.key `
  -tls1_3 `
  -groups X25519MLKEM768 `
  -ciphersuites TLS_AES_128_GCM_SHA256 `
  -www `
  -brief
```

**Terminal 2 — Start the client:**

```powershell
openssl s_client -connect 127.0.0.1:4433 `
  -servername localhost `
  -tls1_3 `
  -groups X25519MLKEM768 `
  -ciphersuites TLS_AES_128_GCM_SHA256 `
  -CAfile .\server.crt `
  -verify 1 `
  -verify_return_error `
  -verify_hostname localhost `
  -keylogfile .\captures\hybrid\hybrid.keys `
  -brief `
  -ign_eof
```

In each test, the client should report `CONNECTION ESTABLISHED` and `Protocol version: TLSv1.3`. Check that the negotiated group matches the test: `X25519` for Test A and `X25519MLKEM768` for Test B.

### Command Options

| Option | Meaning |
|---|---|
| `-accept` | Sets the server address and port. |
| `-4` | Makes the server use IPv4. |
| `-connect` | Sets the server address and port used by the client. |
| `-cert` / `-key` | Selects the server certificate and its private key. |
| `-tls1_3` | Uses TLS 1.3. |
| `-groups` | Selects the allowed key-exchange group. |
| `-ciphersuites` | Selects the TLS 1.3 cipher suite. |
| `-servername` | Sends the server name through SNI. |
| `-CAfile` | Provides the certificate used to trust the local test server. |
| `-verify` / `-verify_return_error` | Enables certificate verification. `-verify_return_error` stops the connection if verification fails. |
| `-verify_hostname` | Checks the server name against the certificate. |
| `-keylogfile` | Saves TLS session secrets so Wireshark can decrypt the handshake. |
| `-www` | Makes the test server return a simple status page for HTTP requests. |
| `-brief` | Shows a short connection summary. |
| `-ign_eof` | Keeps the client connection open when its standard input reaches EOF. |

In the certificate command, `-x509` creates a self-signed certificate. `-newkey ec` and `-pkeyopt` create an EC P-256 key for ECDSA signatures. `-noenc` leaves the private key unencrypted for this local test. `-keyout` and `-out` set the output file names, `-days` sets the certificate validity period, `-subj` sets the subject name, and `-addext` adds certificate extensions.

## 9. Capture and Inspect Traffic in Wireshark

For each manual test:

1. Start the OpenSSL server and wait for `ACCEPT`.
2. Open Wireshark and select **Adapter for loopback traffic capture**.
3. Leave the Capture Filter field empty and start capturing.
4. Run the OpenSSL client.
5. Stop the capture and save the file in the matching folder under `captures`.

Use this display filter to show the TCP connection on port 4433:

```text
tcp.port == 4433
```

### TLS Key Log

TLS 1.3 encrypts handshake messages after Server Hello. To display Client Finished in Wireshark, load the Key Log file for the test:

1. Open **Edit → Preferences → Protocols → TLS**.
2. Set **(Pre)-Master-Secret log filename** to the Key Log file for the current test.
3. Reopen the capture if it was already loaded.

Use `classical.keys` for Test A and `hybrid.keys` for Test B.

### Display Filters for the Three Messages

Use the following filter to show Client Hello, Server Hello, and Client Finished together. Load the matching Key Log file first so Wireshark can decrypt Client Finished.

```text
tcp.port == 4433 && (
    tls.handshake.type == 1 ||
    tls.handshake.type == 2 ||
    (tls.handshake.type == 20)
)
```

You can also display each message separately:

### Display Filters for TLS Handshake Messages

| Captured Frame | Handshake Message(s) | Display Filter |
|---|---|---|
| Client → Server | Client Hello | `tcp.dstport == 4433 && tls.handshake.type == 1` |
| Server → Client | Server Hello + Server Finished | `tcp.srcport == 4433 && (tls.handshake.type == 2 || tls.handshake.type == 20)` |
| Client → Server | Client Finished | `tcp.dstport == 4433 && tls.handshake.type == 20` |

The Server Hello and Server Finished messages appear in the same captured frame in our experiments. Therefore, Wireshark displays them as a single frame in the packet list.

The client sends packets to destination port `4433`. The server sends packets from source port `4433`.

## 10. Automated Benchmark

The script `scripts/python/run_benchmark.py` runs both scenarios automatically. For each scenario, it starts the OpenSSL server and Dumpcap on the Npcap Loopback Adapter, then launches a new OpenSSL client process for each connection. Finally, it saves the packet capture and Key Log files and uses TShark to extract the handshake timestamps.

The script uses only Python's standard library, so you do not need to install any extra packages.

### Check the Environment

Run the following commands from the project root:

```powershell
where.exe openssl
where.exe dumpcap
where.exe tshark
python --version
```

Then check the project setup:

```powershell
python .\scripts\python\run_benchmark.py --check-only
```

### Run a Small Test (Optional)

Run three measured connections and one warm-up connection for each scenario:

```powershell
python .\scripts\python\run_benchmark.py --count 3 --warmup 1
```

### Run the Full Benchmark

For the final evaluation, run 100 measured connections and two warm-up connections for each scenario:

```powershell
python .\scripts\python\run_benchmark.py --count 100 --warmup 2
```

The script runs 102 connections for both Classical X25519 and Hybrid X25519MLKEM768. The two warm-up connections in each scenario are not included in the statistics.

The script captures traffic on the Loopback Adapter without any capture filter and applies the necessary port and TLS filters later using TShark. Before running the benchmark, make sure no manual OpenSSL server is running on port 4433 and no Wireshark capture is active.

## 11. Benchmark Output

The script creates the following files:

```text
captures/
├── classical/
│   ├── classical-x25519-100-trials.pcapng
│   └── classical.keys
└── hybrid/
    ├── hybrid-x25519mlkem768-100-trials.pcapng
    └── hybrid.keys

logs/
├── classical/
│   ├── server.log
│   └── dumpcap.log
└── hybrid/
    ├── server.log
    └── dumpcap.log

results/
└── benchmark/
    ├── classical/
    │   └── trials.csv
    ├── hybrid/
    │   └── trials.csv
    └── summary.csv
```

Each `trials.csv` file contains the timestamps and calculated durations for the TCP streams in that test. The `summary.csv` file contains the mean, median, standard deviation, minimum, maximum, and number of valid trials for each metric.

The script reports these timing metrics:

- Client Hello to Server Hello.
- Client Hello to Server Finished.
- Client Hello to Client Finished.

We use the Client Hello-to-Server Hello and Client Hello-to-Client Finished intervals as our main comparison metrics. The Server Finished interval is also recorded, but it is not a separate measure in our captures because Server Hello and Server Finished share the same frame timestamp.

## 12. Key Share Sizes

The TLS hybrid-group specification defines the following key-share payload sizes:

| Key Share value | X25519 | X25519MLKEM768 |
|---|---:|---:|
| Client `key_exchange` | 32 bytes | 1,216 bytes |
| Server `key_exchange` | 32 bytes | 1,120 bytes |
| Total | 64 bytes | 2,336 bytes |

These values describe only the `key_exchange` data. They are not the sizes of the complete TLS messages, TCP segments, or Ethernet frames.

## 13. References

- NIST, **FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)**: <https://csrc.nist.gov/pubs/fips/203/final>
- IETF, **RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3**: <https://www.rfc-editor.org/rfc/rfc8446>
- IETF, **RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3**: <https://www.rfc-editor.org/rfc/rfc10024>
- Red Hat, **Post-quantum cryptography: Lattice-based cryptography**: <https://www.redhat.com/en/blog/post-quantum-cryptography-lattice-based-cryptography>
- Cloudflare, **Post-quantum cryptography (PQC)**: <https://developers.cloudflare.com/ssl/post-quantum-cryptography>
- OpenSSL, **s_client**: <https://docs.openssl.org/4.1/man1/openssl-s_client>
- OpenSSL, **s_server**: <https://docs.openssl.org/4.1/man1/openssl-s_server>
- OpenSSL, **req**: <https://docs.openssl.org/4.1/man1/openssl-req>
- Wireshark, **TLS Display Filter Reference**: <https://www.wireshark.org/docs/dfref/t/tls.html>