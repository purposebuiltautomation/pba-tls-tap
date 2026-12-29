# pba-tls-tap v0.1.0 (Pure ISO C23)

Zero-dependency ISO C23 (`-std=c23`) passive wire and PCAP/PCAPNG TLS `ClientHello` and `ServerHello` Post-Quantum Cryptography (PQC) sensor for Purpose Built Automation.

`pba-tls-tap` compiles against the C23 standard library and POSIX/Linux kernel headers only (zero third-party C libraries, no `libpcap`, no `OpenSSL`, no `libcap`). It observes passive wire captures or Linux `AF_PACKET` interfaces, reassembles split initial TLS handshakes (including 2-segment 1216-byte `X25519MLKEM768` ClientHellos over 1500B MTU Ethernet), correlates `ClientHello` and `ServerHello` records in constant bounded memory, detects NIST FIPS 203 hybrid ML-KEM adoption and PQC downgrades, and emits verifiable JSON, Day 5 `pba-cbom-diff`-compatible CycloneDX 1.6 CBOMs, and strict-CSP mobile-first HTML reports.

## Architecture (Hexagonal Ports & Zero-Heap Parsing)

- **Checked C23 Core (`include/pba_tls_tap.h`, `src/slice.h`):** Uses ISO C23 `<stdckdint.h>` (`ckd_add`, `ckd_mul`), `nullptr`, `constexpr`, `[[nodiscard]]`, fixed-width `enum : uint8_t`, and `static_assert`. Every packet parse runs with zero heap allocations via `pba_slice_t` bounded cursors and zero large stack frames.
- **Bounded Memory & Salted Hash Table (`src/session_table.c`):** Open-addressed fixed-capacity table capped at `4096` unique flow observations (`8192` hash slots) salted per process via `getrandom()` to prevent hash-flooding DoS. `flow_tag` values are deterministic SHA-256 hashes of normalized 4-tuples so offline capture diffs remain reproducible while emitting zero client IP addresses and zero raw packet payloads.
- **Zero-Heap Initial-Handshake TCP Reassembly (`src/session_table.c`):** Fixed `128 x 4096` byte (512 KiB) reassembly pool keyed by directional 4-tuple and TCP sequence number, assembling multi-segment TLS `ClientHello`/`ServerHello` records (such as real-world 1216-byte `X25519MLKEM768` hybrid shares spanning 2 Ethernet frames) and zeroing/releasing each slot immediately upon record completion or finalization.
- **L2 -> L3 -> L4 -> L5 Parser (`src/wire_parser.c`, `src/tls_parser.c`):**
  - L2: Ethernet II (`LINKTYPE_ETHERNET=1`, up to 2 nested 802.1Q / 802.1ad VLAN tags), Raw IP (`LINKTYPE_RAW=101`), Linux cooked capture v1 (`LINKTYPE_LINUX_SLL=113`), and v2 (`LINKTYPE_LINUX_SLL2=276` for `tcpdump -i any`).
  - L3: IPv4 (`IHL >= 5`, `total_len` validation, clean fragment rejection) and IPv6 (bounded max 4 extension headers for Hop-by-Hop, Routing, Fragment, and Destination Options).
  - L4: TCP (`data_offset >= 5`, sequence/flags extraction, bounded payload slice).
  - L5: TLS Record Header (`0x16` Handshake, `0x0300..0x0304`, ChangeCipherSpec skipping) -> `ClientHello` (`0x01`) and `ServerHello` (`0x02`, with separate RFC 8446 HelloRetryRequest tracking, RFC 8446 Section 4.2 duplicate-extension rejection, exact extension-length consumption, and SCSV `0x00FF`/`0x5600` filtering).
- **PQC & Posture Classifier (`src/pqc_classifier.c`):**
  - NIST FIPS 203 Hybrid PQC: `0x11ec` (`X25519MLKEM768`, QSL 3), `0x11eb` (`SecP256r1MLKEM768`, QSL 3), `0x11ed` (`SecP384r1MLKEM1024`, QSL 5).
  - Pre-standard Draft Hybrid: `0x6399` (`X25519Kyber768Draft00`, `pqc_draft_hybrid`, QSL 1, flagged for FIPS 203 upgrade).
  - Classical Groups: `x25519`, `x448`, `secp256r1`, `secp384r1`, `secp521r1`, `ffdhe2048..8192` (`quantum_vulnerable_classical`, QSL 0).
  - Weak Cipher Suites: NULL (`0x0000`+), EXPORT, RC4, 3DES, DES, and CBC-SHA1.
  - Deterministic Postures: `PQC_HYBRID_READY`, `CLASSICAL_TLS13_ONLY`, `LEGACY_TLS12_FALLBACK`, `WEAK_OR_DEPRECATED_TLS`.
  - Downgrade Tracking: Never inherits ClientHello PQC groups when ServerHello negotiates TLS 1.2 or omits `key_share`; flags both ML-KEM-to-classical and TLS-version downgrades.
- **Input Adapters (`src/pcap_reader.c`, `src/live_capture.c`):**
  - Native `.pcap` reader (little-endian and big-endian, microsecond `0xa1b2c3d4` and nanosecond `0xa1b23c4d`) for files and `stdin` (`--pcap -`, bounded to 100,000 packets by default and 256 MiB max stream bytes).
  - Native `.pcapng` reader (SHB `0x0A0D0D0A`, IDB `0x00000001`, EPB `0x00000006`, SPB `0x00000003`) with trailing length verification before packet dispatch, 256 KiB block cap, 2M total block cap, and 1,024 consecutive non-packet block cap.
  - Optional passive Linux `AF_PACKET` (`SOCK_RAW`) live capture (`--iface <ifname> --max-packets N --duration S`) opening with protocol `0`, attaching a classic kernel BPF TCP/VLAN filter (`SO_ATTACH_FILTER`) before `bind()`, suppressing duplicate loopback `PACKET_OUTGOING` frames, exiting cleanly on `POLLERR`/`POLLHUP`/`POLLNVAL`, and dropping privileges immediately (`PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, `setresgid`/`setresuid` to `nobody` + verification, `SYS_capset` zeroing).
- **Output Adapters (`src/atomic_io.c`, `src/sha256.c`, `src/sort_obs.h`, `src/output_*.c`):**
  - Dirfd-pinned atomic `0600` temp-file write (`open(dir, O_DIRECTORY|O_NOFOLLOW)`, `fstatat(..., AT_SYMLINK_NOFOLLOW)` requiring `S_ISREG`, `getrandom()` temp name, `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`, `fsync(fd)`, `renameat`, `fsync(dirfd)`).
  - Pure C23 FIPS 180-4 SHA-256 canonical digest and deterministic RFC 9562 UUIDv8 `serialNumber`.
  - Reentrant zero-global heapsort, RFC 8259 escaped JSON (`--json`), CycloneDX 1.6 CBOM (`--cbom`), strict-CSP zero-script mobile-first HTML report (`--html`), and terminal summary (`--summary`).

## Quickstart

Build with strict ISO C23 hardening flags (`-fPIE -fstack-clash-protection -fstack-protector-strong -Wl,-z,relro,-z,now,-z,noexecstack`):

```bash
make all
```

Inspect a `.pcap` or `.pcapng` capture and emit all reports:

```bash
./build/pba-tls-tap \
  --pcap build/fixtures/mixed_audit.pcapng \
  --json audit.json \
  --cbom audit.cbom.json \
  --html audit.html
```

Pipe live `tcpdump` output directly over `stdin` (`LINKTYPE_LINUX_SLL2` supported for `-i any`):

```bash
tcpdump -i any -s 0 -w - 'tcp port 443' | ./build/pba-tls-tap --pcap - --max-packets 500 --cbom edge.cbom.json
```

Use as a CI policy gate (exit code `2` when any classical, legacy, weak, or downgraded TLS handshake is observed):

```bash
./build/pba-tls-tap --pcap capture.pcapng --fail-on-classical
```

Passive Linux `AF_PACKET` capture (requires `CAP_NET_RAW`, immediately dropped after bind):

```bash
./build/pba-tls-tap --iface eth0 --max-packets 2000 --duration 15 --cbom live.cbom.json
```

Cross-tool CycloneDX 1.6 diffing with Day 5 `pba-cbom-diff`:

```bash
pba-cbom-diff diff baseline.cbom.json current.cbom.json
```

## Testing, Sanitizers & Fuzzing

```bash
# Generate deterministic fixtures, run GCC + Clang C23 test suites, sanitizers, and E2E Playwright checks
make verify

# Run Clang ASan+UBSan and GCC sanitizer test suites directly
make test-sanitizers

# Run Clang libFuzzer (ASan + UBSan) for 120,000+ iterations on packet + pcap/pcapng + reassembly parsers
make fuzz FUZZ_RUNS=120000
```

## Container Usage (`FROM scratch` Static-PIE)

```bash
podman build -f Containerfile -t localhost/pba-tls-tap:v0.1.0 .
podman run --rm -i --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  localhost/pba-tls-tap:v0.1.0 --pcap - --json - < capture.pcap
```

## Security Guarantees

- **Zero Payload Echo & Zero Client IP Logging:** Never retains ClientHello/ServerHello randoms, session IDs, key_share public keys, raw packets, or client IP addresses; partial TCP reassembly slots are wiped with `memset` immediately after parse or finalize.
- **Strict Input Sanitization:** SNI hostnames are validated against RFC 1035 ASCII allowlist (`[A-Za-z0-9.-]`, max 253 bytes); ALPN tokens are validated against `[A-Za-z0-9._/+:-]` (max 32 bytes); duplicate TLS extensions and trailing extension garbage fail closed.
- **Bounded Execution:** Hard ceilings on stream size (`256 MiB`), default `stdin` packet cap (`100,000`), packet size (`65,536` B), pcapng block length (`262,144` B), total pcapng blocks (`2,000,000`), consecutive non-packet blocks (`1,024`), TCP reassembly pool (`128 x 4,096` B), VLAN nesting (`2`), IPv6 extension header chains (`4`), TLS records per packet (`8`), extensions (`64`), and session table capacity (`4,096`).

## License

Apache License 2.0. Copyright 2026 Purpose Built Automation LLC.
