#!/usr/bin/env python3
"""Deterministic PCAP/PCAPNG fixture generator for pba-tls-tap v0.1.0.

Generates little-endian, big-endian, nanosecond .pcap and .pcapng fixtures
covering NIST FIPS 203 hybrid PQC, draft Kyber, classical TLS 1.3, PQC
downgrades, legacy TLS 1.2, weak ciphers, IPv6 + VLANs, Linux SLL/SLL2,
HelloRetryRequest, and adversarial malformed frames.
"""

from __future__ import annotations

import os
import struct
import sys

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

HRR_RANDOM = bytes([
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
])


def build_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_sni_ext(host_bytes: bytes) -> bytes:
    entry = struct.pack("!BH", 0, len(host_bytes)) + host_bytes
    return build_ext(0x0000, struct.pack("!H", len(entry)) + entry)


def build_alpn_ext(protos: list[bytes]) -> bytes:
    items = b"".join(struct.pack("!B", len(p)) + p for p in protos)
    return build_ext(0x0010, struct.pack("!H", len(items)) + items)


def build_groups_ext(groups: list[int]) -> bytes:
    body = b"".join(struct.pack("!H", g) for g in groups)
    return build_ext(0x000A, struct.pack("!H", len(body)) + body)


def build_ch_versions_ext(versions: list[int]) -> bytes:
    body = b"".join(struct.pack("!H", v) for v in versions)
    return build_ext(0x002B, struct.pack("!B", len(body)) + body)


def build_ch_key_share_ext(shares: list[tuple[int, int]]) -> bytes:
    entries = []
    for group_id, key_len in shares:
        entries.append(struct.pack("!HH", group_id, key_len) + (b"\x42" * key_len))
    blob = b"".join(entries)
    return build_ext(0x0033, struct.pack("!H", len(blob)) + blob)


def build_client_hello(
    *,
    record_ver: int = 0x0301,
    legacy_ver: int = 0x0303,
    ciphers: list[int],
    sni: bytes | None = None,
    alpn: list[bytes] | None = None,
    groups: list[int] | None = None,
    versions: list[int] | None = None,
    key_shares: list[tuple[int, int]] | None = None,
) -> bytes:
    exts = bytearray()
    if sni is not None:
        exts += build_sni_ext(sni)
    if alpn is not None:
        exts += build_alpn_ext(alpn)
    if groups is not None:
        exts += build_groups_ext(groups)
    if versions is not None:
        exts += build_ch_versions_ext(versions)
    if key_shares is not None:
        exts += build_ch_key_share_ext(key_shares)

    cs_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    body = bytearray()
    body += struct.pack("!H", legacy_ver)
    body += b"\x11" * 32  # client random
    body += b"\x20" + (b"\x22" * 32)  # legacy session id (32 bytes)
    body += struct.pack("!H", len(cs_bytes)) + cs_bytes
    body += b"\x01\x00"  # compression methods: null
    if exts:
        body += struct.pack("!H", len(exts)) + exts

    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + bytes(body)
    return struct.pack("!BHH", 0x16, record_ver, len(hs)) + hs


def build_server_hello(
    *,
    record_ver: int = 0x0303,
    legacy_ver: int = 0x0303,
    cipher: int,
    selected_version: int | None = None,
    selected_group: int | None = None,
    key_len: int = 64,
    is_hrr: bool = False,
    alpn: bytes | None = None,
) -> bytes:
    exts = bytearray()
    if selected_version is not None:
        exts += build_ext(0x002B, struct.pack("!H", selected_version))
    if selected_group is not None:
        if is_hrr:
            exts += build_ext(0x0033, struct.pack("!H", selected_group))
        else:
            exts += build_ext(
                0x0033,
                struct.pack("!HH", selected_group, key_len) + (b"\x77" * key_len),
            )
    if alpn is not None:
        exts += build_alpn_ext([alpn])

    body = bytearray()
    body += struct.pack("!H", legacy_ver)
    body += HRR_RANDOM if is_hrr else (b"\x33" * 32)
    body += b"\x20" + (b"\x22" * 32)
    body += struct.pack("!HB", cipher, 0x00)
    if exts:
        body += struct.pack("!H", len(exts)) + exts

    hs = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + bytes(body)
    return struct.pack("!BHH", 0x16, record_ver, len(hs)) + hs


def build_tcp(src_port: int, dst_port: int, payload: bytes, *, seq: int = 1, flags: int = 0x18) -> bytes:
    return struct.pack("!HHIIBBHHH", src_port, dst_port, seq & 0xFFFFFFFF, 1, 0x50, flags, 65535, 0, 0) + payload


def build_ipv4(
    src_ip: bytes,
    dst_ip: bytes,
    l4_payload: bytes,
    *,
    proto: int = 6,
    flags_frag: int = 0x4000,
    ihl: int = 5,
    total_len_override: int | None = None,
) -> bytes:
    hdr_len = ihl * 4
    opts = b"\x00" * max(0, hdr_len - 20)
    total_len = (hdr_len + len(l4_payload)) if total_len_override is None else total_len_override
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | (ihl & 0x0F),
        0,
        total_len & 0xFFFF,
        0x1234,
        flags_frag,
        64,
        proto,
        0,
        src_ip,
        dst_ip,
    )
    return hdr + opts + l4_payload


def build_ipv6(
    src_ip: bytes,
    dst_ip: bytes,
    l4_payload: bytes,
    *,
    ext_headers: list[tuple[int, bytes]] | None = None,
    final_proto: int = 6,
) -> bytes:
    chain = bytearray()
    if ext_headers:
        first_nh = ext_headers[0][0]
        for idx, (hdr_type, body) in enumerate(ext_headers):
            next_nh = ext_headers[idx + 1][0] if idx + 1 < len(ext_headers) else final_proto
            if hdr_type == 44:
                # 8-byte fragment header (body is 6 bytes)
                chain += struct.pack("!BB", next_nh, 0) + body[:6].ljust(6, b"\x00")
            else:
                # Generic option header: total length = (ext_len + 1) * 8
                pad_body = body[:6].ljust(6, b"\x00")
                chain += struct.pack("!BB", next_nh, 0) + pad_body
    else:
        first_nh = final_proto

    payload = bytes(chain) + l4_payload
    hdr = struct.pack("!IHBB16s16s", 6 << 28, len(payload), first_nh, 64, src_ip, dst_ip)
    return hdr + payload


def wrap_ethernet(l3: bytes, ethertype: int = 0x0800, vlans: list[tuple[int, int]] | None = None) -> bytes:
    dst = b"\x00\x11\x22\x33\x44\x55"
    src = b"\x66\x77\x88\x99\xaa\xbb"
    out = bytearray(dst + src)
    if vlans:
        for tpid, vid in vlans:
            out += struct.pack("!HH", tpid, vid)
    out += struct.pack("!H", ethertype)
    out += l3
    return bytes(out)


def wrap_sll(l3: bytes, proto: int = 0x0800) -> bytes:
    return struct.pack("!HHH8sH", 0, 1, 6, b"\x00" * 8, proto) + l3


def wrap_sll2(l3: bytes, proto: int = 0x0800) -> bytes:
    return struct.pack("!HHIHBB8s", proto, 0, 1, 1, 0, 6, b"\x00" * 8) + l3


def write_pcap(
    path: str,
    frames: list[tuple[int, int, bytes]],
    *,
    linktype: int = LINKTYPE_ETHERNET,
    big_endian: bool = False,
    nanosecond: bool = False,
) -> None:
    endian = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    with open(path, "wb") as fp:
        fp.write(struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, 65535, linktype))
        for ts_sec, ts_sub, data in frames:
            fp.write(struct.pack(f"{endian}IIII", ts_sec, ts_sub, len(data), len(data)))
            fp.write(data)


def pcapng_block(block_type: int, body: bytes, *, big_endian: bool = False) -> bytes:
    endian = ">" if big_endian else "<"
    pad = (4 - (len(body) % 4)) % 4
    total_len = 12 + len(body) + pad
    return (
        struct.pack(f"{endian}II", block_type, total_len)
        + body
        + (b"\x00" * pad)
        + struct.pack(f"{endian}I", total_len)
    )


def write_pcapng(
    path: str,
    linktypes: list[int],
    packets: list[tuple[int, int, bytes]],
    *,
    big_endian: bool = False,
) -> None:
    endian = ">" if big_endian else "<"
    out = bytearray()
    # SHB: byte-order magic (0x1A2B3C4D), major=1, minor=0, section_len=-1
    shb_body = struct.pack(f"{endian}IHHq", 0x1A2B3C4D, 1, 0, -1)
    out += pcapng_block(0x0A0D0D0A, shb_body, big_endian=big_endian)

    for lt in linktypes:
        idb_body = struct.pack(f"{endian}HHI", lt, 0, 65535)
        out += pcapng_block(0x00000001, idb_body, big_endian=big_endian)

    for iface_id, ts_us, data in packets:
        ts_hi = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo = ts_us & 0xFFFFFFFF
        pad = (4 - (len(data) % 4)) % 4
        epb_body = (
            struct.pack(f"{endian}IIIII", iface_id, ts_hi, ts_lo, len(data), len(data))
            + data
            + (b"\x00" * pad)
        )
        out += pcapng_block(0x00000006, epb_body, big_endian=big_endian)

    with open(path, "wb") as fp:
        fp.write(out)


def ip4(a: int, b: int, c: int, d: int) -> bytes:
    return bytes([a, b, c, d])


def ip6_test(last_byte: int) -> bytes:
    return bytes([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last_byte])


def generate_all(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    ts0 = 1798480000

    # 1. Pure FIPS 203 Hybrid PQC PCAP (LE microsecond, Ethernet II)
    hybrid_frames: list[tuple[int, int, bytes]] = []
    # Flow 1: X25519MLKEM768 (0x11EC)
    ch1 = build_client_hello(
        ciphers=[0x0A0A, 0x1302, 0x1301, 0x1303],
        sni=b"pqc-edge.purposebuiltautomation.com",
        alpn=[b"h2", b"http/1.1"],
        groups=[0x1A1A, 0x11EC, 0x001D, 0x0017],
        versions=[0x2A2A, 0x0304, 0x0303],
        key_shares=[(0x1A1A, 1), (0x11EC, 1216), (0x001D, 32)],
    )
    sh1 = build_server_hello(
        cipher=0x1302,
        selected_version=0x0304,
        selected_group=0x11EC,
        key_len=1120,
    )
    hybrid_frames.append((ts0, 100, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 10), ip4(198, 51, 100, 10), build_tcp(51001, 443, ch1)))))
    hybrid_frames.append((ts0, 200, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 10), ip4(192, 0, 2, 10), build_tcp(443, 51001, sh1)))))

    # Flow 2: SecP384r1MLKEM1024 (0x11ED)
    ch2 = build_client_hello(
        ciphers=[0x1302],
        sni=b"gov-api.purposebuiltautomation.com",
        alpn=[b"h2"],
        groups=[0x11ED, 0x0018],
        versions=[0x0304],
        key_shares=[(0x11ED, 128)],
    )
    sh2 = build_server_hello(cipher=0x1302, selected_version=0x0304, selected_group=0x11ED, key_len=128)
    hybrid_frames.append((ts0 + 1, 100, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 11), ip4(198, 51, 100, 11), build_tcp(51002, 443, ch2)))))
    hybrid_frames.append((ts0 + 1, 200, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 11), ip4(192, 0, 2, 11), build_tcp(443, 51002, sh2)))))

    # Flow 3: SecP256r1MLKEM768 (0x11EB)
    ch3 = build_client_hello(
        ciphers=[0x1302, 0x1303],
        sni=b"fips-p256.purposebuiltautomation.com",
        alpn=[b"h2"],
        groups=[0x11EB, 0x0017],
        versions=[0x0304],
        key_shares=[(0x11EB, 128)],
    )
    sh3 = build_server_hello(cipher=0x1303, selected_version=0x0304, selected_group=0x11EB, key_len=128)
    hybrid_frames.append((ts0 + 2, 100, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 12), ip4(198, 51, 100, 12), build_tcp(51003, 8443, ch3)))))
    hybrid_frames.append((ts0 + 2, 200, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 12), ip4(192, 0, 2, 12), build_tcp(8443, 51003, sh3)))))

    write_pcap(os.path.join(out_dir, "hybrid_pqc.pcap"), hybrid_frames)

    # 2. Comprehensive Mixed Audit PCAPNG (Ethernet, Raw IP, SLL, SLL2, IPv6+VLAN, HRR, Downgrade, Legacy, Weak)
    pcapng_pkts: list[tuple[int, int, bytes]] = []
    # iface 0 = ETHERNET, iface 1 = RAW, iface 2 = LINUX_SLL, iface 3 = LINUX_SLL2

    # Flow A (Ethernet): PQC Hybrid X25519MLKEM768
    pcapng_pkts.append((0, ts0 * 1_000_000 + 1, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 20), ip4(198, 51, 100, 20), build_tcp(52001, 443, ch1)))))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 2, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 20), ip4(192, 0, 2, 20), build_tcp(443, 52001, sh1)))))

    # Flow B (Ethernet): Server PQC downgrade (client offers 0x11EC, server selects classical 0x001D)
    ch_dg = build_client_hello(
        ciphers=[0x1302, 0x1301],
        sni=b"downgrade-edge.example.com",
        alpn=[b"h2"],
        groups=[0x11EC, 0x001D],
        versions=[0x0304, 0x0303],
        key_shares=[(0x11EC, 256), (0x001D, 32)],
    )
    sh_dg = build_server_hello(cipher=0x1301, selected_version=0x0304, selected_group=0x001D, key_len=32)
    pcapng_pkts.append((0, ts0 * 1_000_000 + 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 21), ip4(198, 51, 100, 21), build_tcp(52002, 443, ch_dg)))))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 11, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 21), ip4(192, 0, 2, 21), build_tcp(443, 52002, sh_dg)))))

    # Flow C (Linux SLL2 - tcpdump -i any): Classical TLS 1.3 x25519
    ch_cl = build_client_hello(
        ciphers=[0x1301, 0x1302],
        sni=b"classical-tls13.example.com",
        alpn=[b"http/1.1"],
        groups=[0x001D, 0x0017],
        versions=[0x0304, 0x0303],
        key_shares=[(0x001D, 32)],
    )
    sh_cl = build_server_hello(cipher=0x1301, selected_version=0x0304, selected_group=0x001D, key_len=32)
    pcapng_pkts.append((3, ts0 * 1_000_000 + 20, wrap_sll2(build_ipv4(ip4(192, 0, 2, 22), ip4(198, 51, 100, 22), build_tcp(52003, 443, ch_cl)))))
    pcapng_pkts.append((3, ts0 * 1_000_000 + 21, wrap_sll2(build_ipv4(ip4(198, 51, 100, 22), ip4(192, 0, 2, 22), build_tcp(443, 52003, sh_cl)))))

    # Flow D (Linux SLL v1): Draft Kyber768 (0x6399)
    ch_dr = build_client_hello(
        ciphers=[0x1302],
        sni=b"draft-kyber.example.com",
        alpn=[b"h2"],
        groups=[0x6399, 0x001D],
        versions=[0x0304],
        key_shares=[(0x6399, 128)],
    )
    sh_dr = build_server_hello(cipher=0x1302, selected_version=0x0304, selected_group=0x6399, key_len=128)
    pcapng_pkts.append((2, ts0 * 1_000_000 + 30, wrap_sll(build_ipv4(ip4(192, 0, 2, 23), ip4(198, 51, 100, 23), build_tcp(52004, 443, ch_dr)))))
    pcapng_pkts.append((2, ts0 * 1_000_000 + 31, wrap_sll(build_ipv4(ip4(198, 51, 100, 23), ip4(192, 0, 2, 23), build_tcp(443, 52004, sh_dr)))))

    # Flow E (Raw IP): Legacy TLS 1.2 fallback (modern AEAD)
    ch_12 = build_client_hello(
        ciphers=[0xC030, 0xC02F],
        sni=b"legacy-tls12.example.com",
        alpn=[b"http/1.1"],
        groups=[0x0017, 0x0018],
        versions=[0x0303],
    )
    sh_12 = build_server_hello(cipher=0xC030, legacy_ver=0x0303)
    pcapng_pkts.append((1, ts0 * 1_000_000 + 40, build_ipv4(ip4(192, 0, 2, 24), ip4(198, 51, 100, 24), build_tcp(52005, 443, ch_12))))
    pcapng_pkts.append((1, ts0 * 1_000_000 + 41, build_ipv4(ip4(198, 51, 100, 24), ip4(192, 0, 2, 24), build_tcp(443, 52005, sh_12))))

    # Flow F (Ethernet + 802.1Q VLAN + IPv6 with 2 extension headers): Legacy TLS 1.2 + Weak CBC-SHA1
    ch_wk = build_client_hello(
        ciphers=[0x002F, 0x0035],
        sni=b"weak-cbc-v6.example.com",
        groups=[0x0017],
        versions=[0x0303],
    )
    sh_wk = build_server_hello(cipher=0x002F, legacy_ver=0x0303)
    v6_ch = build_ipv6(ip6_test(1), ip6_test(2), build_tcp(52006, 443, ch_wk), ext_headers=[(0, b"\x00" * 6), (60, b"\x00" * 6)])
    v6_sh = build_ipv6(ip6_test(2), ip6_test(1), build_tcp(443, 52006, sh_wk), ext_headers=[(43, b"\x00" * 6)])
    pcapng_pkts.append((0, ts0 * 1_000_000 + 50, wrap_ethernet(v6_ch, ethertype=0x86DD, vlans=[(0x8100, 100)])))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 51, wrap_ethernet(v6_sh, ethertype=0x86DD, vlans=[(0x8100, 100)])))

    # Flow G (Ethernet + 2 nested QinQ VLANs 802.1ad + 802.1Q): Deprecated TLS 1.0 + RC4
    ch_10 = build_client_hello(
        record_ver=0x0301,
        legacy_ver=0x0301,
        ciphers=[0x0005, 0x000A],
        sni=b"tls10-rc4.example.com",
    )
    sh_10 = build_server_hello(record_ver=0x0301, legacy_ver=0x0301, cipher=0x0005)
    pcapng_pkts.append((0, ts0 * 1_000_000 + 60, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 26), ip4(198, 51, 100, 26), build_tcp(52007, 443, ch_10)), vlans=[(0x88A8, 200), (0x8100, 201)])))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 61, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 26), ip4(192, 0, 2, 26), build_tcp(443, 52007, sh_10)), vlans=[(0x88A8, 200), (0x8100, 201)])))

    # Flow H (Ethernet): HelloRetryRequest upgrading client to X25519MLKEM768
    ch_hrr1 = build_client_hello(
        ciphers=[0x1302],
        sni=b"hrr-pqc.example.com",
        alpn=[b"h2"],
        groups=[0x11EC, 0x001D],
        versions=[0x0304],
        key_shares=[(0x001D, 32)],
    )
    sh_hrr = build_server_hello(cipher=0x1302, selected_version=0x0304, selected_group=0x11EC, is_hrr=True)
    ch_hrr2 = build_client_hello(
        ciphers=[0x1302],
        sni=b"hrr-pqc.example.com",
        alpn=[b"h2"],
        groups=[0x11EC, 0x001D],
        versions=[0x0304],
        key_shares=[(0x11EC, 256)],
    )
    sh_hrr_fin = build_server_hello(cipher=0x1302, selected_version=0x0304, selected_group=0x11EC, key_len=256)
    pcapng_pkts.append((0, ts0 * 1_000_000 + 70, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 27), ip4(198, 51, 100, 27), build_tcp(52008, 443, ch_hrr1)))))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 71, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 27), ip4(192, 0, 2, 27), build_tcp(443, 52008, sh_hrr)))))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 72, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 27), ip4(198, 51, 100, 27), build_tcp(52008, 443, ch_hrr2)))))
    pcapng_pkts.append((0, ts0 * 1_000_000 + 73, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 27), ip4(192, 0, 2, 27), build_tcp(443, 52008, sh_hrr_fin)))))

    write_pcapng(
        os.path.join(out_dir, "mixed_audit.pcapng"),
        [LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2],
        pcapng_pkts,
    )

    # 3. Big-Endian Microsecond PCAP with Linux SLL2
    write_pcap(
        os.path.join(out_dir, "be_sll2.pcap"),
        [
            (ts0, 500, wrap_sll2(build_ipv4(ip4(192, 0, 2, 30), ip4(198, 51, 100, 30), build_tcp(53001, 443, ch1)))),
            (ts0, 600, wrap_sll2(build_ipv4(ip4(198, 51, 100, 30), ip4(192, 0, 2, 30), build_tcp(443, 53001, sh1)))),
        ],
        linktype=LINKTYPE_LINUX_SLL2,
        big_endian=True,
        nanosecond=False,
    )

    # 4. Little-Endian Nanosecond PCAP with Raw IP (IPv6)
    v6_pqc_ch = build_ipv6(ip6_test(10), ip6_test(11), build_tcp(54001, 443, ch2))
    v6_pqc_sh = build_ipv6(ip6_test(11), ip6_test(10), build_tcp(443, 54001, sh2))
    write_pcap(
        os.path.join(out_dir, "le_nano_raw_v6.pcap"),
        [(ts0, 123456789, v6_pqc_ch), (ts0, 223456789, v6_pqc_sh)],
        linktype=LINKTYPE_RAW,
        big_endian=False,
        nanosecond=True,
    )

    # 5. Adversarial malformed frames inside a valid PCAP
    adv_frames: list[tuple[int, int, bytes]] = []
    # 5a. Truncated ethernet frame (6 bytes)
    adv_frames.append((ts0, 1, b"\x00\x11\x22\x33\x44\x55"))
    # 5b. 3 nested VLAN tags (> max 2)
    adv_frames.append((ts0, 2, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 1), ip4(198, 51, 100, 1), build_tcp(1234, 443, ch1)), vlans=[(0x8100, 1), (0x8100, 2), (0x8100, 3)])))
    # 5c. IPv4 bad IHL (< 5)
    adv_frames.append((ts0, 3, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 1), ip4(198, 51, 100, 1), build_tcp(1234, 443, ch1), ihl=2))))
    # 5d. IPv4 total_len larger than captured length
    adv_frames.append((ts0, 4, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 1), ip4(198, 51, 100, 1), build_tcp(1234, 443, ch1), total_len_override=40000))))
    # 5e. IPv4 fragmented packet (MF=1)
    adv_frames.append((ts0, 5, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 1), ip4(198, 51, 100, 1), build_tcp(1234, 443, ch1), flags_frag=0x2000))))
    # 5f. IPv6 extension-header chain of 5 headers (> max 4 amplification defense)
    v6_ext5 = build_ipv6(
        ip6_test(30),
        ip6_test(31),
        build_tcp(55001, 443, ch1),
        ext_headers=[(0, b"\x00" * 6), (43, b"\x00" * 6), (60, b"\x00" * 6), (0, b"\x00" * 6), (60, b"\x00" * 6)],
    )
    adv_frames.append((ts0, 6, wrap_ethernet(v6_ext5, ethertype=0x86DD)))
    # 5g. Truncated TLS record (record says 500 bytes, only 12 bytes follow)
    trunc_tls = struct.pack("!BHH", 0x16, 0x0301, 500) + b"\x01\x00\x01\xf0\x03\x03"
    adv_frames.append((ts0, 7, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 40), ip4(198, 51, 100, 40), build_tcp(55002, 443, trunc_tls)))))
    # 5h. CRLF / JSON quote / XSS / non-ASCII UTF-8 injection in SNI and ALPN
    ch_inj = build_client_hello(
        ciphers=[0x1302],
        sni=b'evil.com\r\n"pwned":true<script>\xff\xfe',
        alpn=[b'h2"\r\n<script>'],
        groups=[0x11EC],
        versions=[0x0304],
        key_shares=[(0x11EC, 64)],
    )
    adv_frames.append((ts0, 8, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 41), ip4(198, 51, 100, 41), build_tcp(55003, 443, ch_inj)))))
    # 5i. Non-TLS plaintext HTTP traffic
    adv_frames.append((ts0, 9, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 42), ip4(198, 51, 100, 42), build_tcp(55004, 80, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))))

    write_pcap(os.path.join(out_dir, "adversarial_frames.pcap"), adv_frames)

    # 6. Adversarial PCAP with 0xFFFFFFFF incl_len integer overflow attempt
    with open(os.path.join(out_dir, "adversarial_pcap_overflow.pcap"), "wb") as fp:
        fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        fp.write(struct.pack("<IIII", ts0, 0, 0xFFFFFFFF, 0xFFFFFFFF))
        fp.write(b"\x00" * 32)

    # 7. Adversarial PCAPNG with 0-length block
    with open(os.path.join(out_dir, "adversarial_pcapng_zero.pcapng"), "wb") as fp:
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        fp.write(pcapng_block(0x0A0D0D0A, shb_body))
        fp.write(struct.pack("<II", 0x00000001, 0))

    # 8. Adversarial PCAPNG with 0xFFFFFFFF huge block length
    with open(os.path.join(out_dir, "adversarial_pcapng_huge.pcapng"), "wb") as fp:
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        fp.write(pcapng_block(0x0A0D0D0A, shb_body))
        fp.write(struct.pack("<II", 0x00000006, 0xFFFFFFFF))

    # 9. W3: Realistic 2-segment 1216-byte X25519MLKEM768 ClientHello split over 1500B Ethernet MTU
    ch_big = build_client_hello(
        ciphers=[0x0A0A, 0x1302, 0x1301, 0x1303],
        sni=b"reasm-pqc.purposebuiltautomation.com",
        alpn=[b"h2", b"http/1.1"],
        groups=[0x1A1A, 0x11EC, 0x001D, 0x0017],
        versions=[0x0304, 0x0303],
        key_shares=[(0x11EC, 1216), (0x001D, 32)],
    )
    # Pad record with an extra GREASE/padding extension (0x0015) so total > 1500B MTU
    # Rebuild with padding extension to guarantee 2-segment split at 1448B MSS
    pad_ext = build_ext(0x0015, b"\x00" * 300)
    # Reconstruct ClientHello with padding extension cleanly
    exts_big = bytearray()
    exts_big += build_sni_ext(b"reasm-pqc.purposebuiltautomation.com")
    exts_big += build_alpn_ext([b"h2", b"http/1.1"])
    exts_big += build_groups_ext([0x1A1A, 0x11EC, 0x001D, 0x0017])
    exts_big += build_ch_versions_ext([0x0304, 0x0303])
    exts_big += build_ch_key_share_ext([(0x11EC, 1216), (0x001D, 32)])
    exts_big += pad_ext
    cs_big = b"".join(struct.pack("!H", c) for c in [0x0A0A, 0x1302, 0x1301, 0x1303])
    body_big = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + b"\x20" + (b"\x22" * 32)
        + struct.pack("!H", len(cs_big)) + cs_big
        + b"\x01\x00"
        + struct.pack("!H", len(exts_big)) + bytes(exts_big)
    )
    hs_big = struct.pack("!B", 0x01) + len(body_big).to_bytes(3, "big") + body_big
    rec_big = struct.pack("!BHH", 0x16, 0x0301, len(hs_big)) + hs_big
    assert len(rec_big) > 1500, f"Expected >1500B ML-KEM768 ClientHello, got {len(rec_big)}"
    seg1 = rec_big[:1448]
    seg2 = rec_big[1448:]
    sh_big = build_server_hello(cipher=0x1302, selected_version=0x0304, selected_group=0x11EC, key_len=1120)
    write_pcap(
        os.path.join(out_dir, "split_mlkem_mtu1500.pcap"),
        [
            (ts0, 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 60), ip4(198, 51, 100, 60), build_tcp(56001, 443, seg1, seq=1000)))),
            (ts0, 20, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 60), ip4(198, 51, 100, 60), build_tcp(56001, 443, seg2, seq=1000 + len(seg1))))),
            (ts0, 30, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 60), ip4(192, 0, 2, 60), build_tcp(443, 56001, sh_big, seq=5000)))),
        ],
    )

    # 10. B4a: TLS 1.3+ML-KEM ClientHello downgraded to TLS 1.2 ServerHello (no key_share)
    ch_dg12 = build_client_hello(
        ciphers=[0x1302, 0xC030],
        sni=b"downgrade-tls12.example.com",
        groups=[0x11EC, 0x001D],
        versions=[0x0304, 0x0303],
        key_shares=[(0x11EC, 128)],
    )
    sh_dg12 = build_server_hello(cipher=0xC030, legacy_ver=0x0303)
    write_pcap(
        os.path.join(out_dir, "tls12_downgrade.pcap"),
        [
            (ts0, 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 61), ip4(198, 51, 100, 61), build_tcp(56002, 443, ch_dg12)))),
            (ts0, 20, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 61), ip4(192, 0, 2, 61), build_tcp(443, 56002, sh_dg12)))),
        ],
    )

    # 11. B4b: Aborted HRR (ClientHello + HRR only, no final ServerHello)
    write_pcap(
        os.path.join(out_dir, "hrr_aborted.pcap"),
        [
            (ts0, 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 62), ip4(198, 51, 100, 62), build_tcp(56003, 443, ch_hrr1)))),
            (ts0, 20, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 62), ip4(192, 0, 2, 62), build_tcp(443, 56003, sh_hrr)))),
        ],
    )

    # 12. B4c: Weak-only ClientHello + SCSV (0x00FF & 0x5600) must classify WEAK_OR_DEPRECATED_TLS
    ch_scsv = build_client_hello(
        ciphers=[0x002F, 0x00FF, 0x5600],
        sni=b"weak-scsv.example.com",
        groups=[0x0017],
        versions=[0x0303],
    )
    write_pcap(
        os.path.join(out_dir, "weak_scsv.pcap"),
        [
            (ts0, 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 63), ip4(198, 51, 100, 63), build_tcp(56004, 443, ch_scsv)))),
        ],
    )

    # 13. B4d: NULL cipher 0x0000 (TLS_NULL_WITH_NULL_NULL) must emit CBOM weak component
    ch_null = build_client_hello(
        ciphers=[0x0000],
        sni=b"null-cipher.example.com",
        versions=[0x0303],
    )
    sh_null = build_server_hello(cipher=0x0000, legacy_ver=0x0303)
    write_pcap(
        os.path.join(out_dir, "null_cipher_0000.pcap"),
        [
            (ts0, 10, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 64), ip4(198, 51, 100, 64), build_tcp(56005, 443, ch_null)))),
            (ts0, 20, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 64), ip4(192, 0, 2, 64), build_tcp(443, 56005, sh_null)))),
        ],
    )

    # 14. B5: Duplicate TLS extensions & trailing extension garbage must fail closed
    dup_exts_sh = build_ext(0x002B, struct.pack("!H", 0x0303)) + build_ext(0x002B, struct.pack("!H", 0x0304))
    sh_dup_body = struct.pack("!H", 0x0303) + (b"\x33" * 32) + b"\x00" + struct.pack("!HB", 0x1302, 0) + struct.pack("!H", len(dup_exts_sh)) + dup_exts_sh
    sh_dup_hs = struct.pack("!B", 0x02) + len(sh_dup_body).to_bytes(3, "big") + sh_dup_body
    sh_dup_rec = struct.pack("!BHH", 0x16, 0x0303, len(sh_dup_hs)) + sh_dup_hs

    dup_exts_ch = build_sni_ext(b"first.example.com") + build_sni_ext(b"second.example.com")
    ch_dup_body = struct.pack("!H", 0x0303) + (b"\x11" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1302) + b"\x01\x00" + struct.pack("!H", len(dup_exts_ch)) + dup_exts_ch
    ch_dup_hs = struct.pack("!B", 0x01) + len(ch_dup_body).to_bytes(3, "big") + ch_dup_body
    ch_dup_rec = struct.pack("!BHH", 0x16, 0x0301, len(ch_dup_hs)) + ch_dup_hs

    bad_hrr_exts = build_ext(0x002B, struct.pack("!H", 0x0304)) + build_ext(0x0033, struct.pack("!HH", 0x11EC, 0x0000))
    hrr_bad_body = struct.pack("!H", 0x0303) + HRR_RANDOM + b"\x00" + struct.pack("!HB", 0x1302, 0) + struct.pack("!H", len(bad_hrr_exts)) + bad_hrr_exts
    hrr_bad_hs = struct.pack("!B", 0x02) + len(hrr_bad_body).to_bytes(3, "big") + hrr_bad_body
    hrr_bad_rec = struct.pack("!BHH", 0x16, 0x0303, len(hrr_bad_hs)) + hrr_bad_hs

    trail_grp_ext = build_ext(0x000A, struct.pack("!HH", 2, 0x11EC) + b"\x99\x99")
    ch_trail_body = struct.pack("!H", 0x0303) + (b"\x11" * 32) + b"\x00" + struct.pack("!HH", 2, 0x1302) + b"\x01\x00" + struct.pack("!H", len(trail_grp_ext)) + trail_grp_ext
    ch_trail_hs = struct.pack("!B", 0x01) + len(ch_trail_body).to_bytes(3, "big") + ch_trail_body
    ch_trail_rec = struct.pack("!BHH", 0x16, 0x0301, len(ch_trail_hs)) + ch_trail_hs

    write_pcap(
        os.path.join(out_dir, "dup_ext_attack.pcap"),
        [
            (ts0, 1, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 65), ip4(192, 0, 2, 65), build_tcp(443, 56010, sh_dup_rec)))),
            (ts0, 2, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 66), ip4(198, 51, 100, 66), build_tcp(56011, 443, ch_dup_rec)))),
            (ts0, 3, wrap_ethernet(build_ipv4(ip4(198, 51, 100, 67), ip4(192, 0, 2, 67), build_tcp(443, 56012, hrr_bad_rec)))),
            (ts0, 4, wrap_ethernet(build_ipv4(ip4(192, 0, 2, 68), ip4(198, 51, 100, 68), build_tcp(56013, 443, ch_trail_rec)))),
        ],
    )

    # 15. B1: PCAPNG consecutive non-packet block flood (>1024) must fail closed with PBA_ERR_LIMIT
    with open(os.path.join(out_dir, "adversarial_pcapng_nonpkt_flood.pcapng"), "wb") as fp:
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        fp.write(pcapng_block(0x0A0D0D0A, shb_body))
        idb_body = struct.pack("<HHI", LINKTYPE_ETHERNET, 0, 65535)
        idb_blk = pcapng_block(0x00000001, idb_body)
        for _ in range(1030):
            fp.write(idb_blk)

    # 16. W5: PCAPNG EPB with corrupted trailing block length must fail BEFORE dispatching packet
    with open(os.path.join(out_dir, "adversarial_pcapng_bad_tail.pcapng"), "wb") as fp:
        shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
        fp.write(pcapng_block(0x0A0D0D0A, shb_body))
        fp.write(pcapng_block(0x00000001, struct.pack("<HHI", LINKTYPE_ETHERNET, 0, 65535)))
        pkt_data = wrap_ethernet(build_ipv4(ip4(192, 0, 2, 70), ip4(198, 51, 100, 70), build_tcp(56020, 443, ch1)))
        pad = (4 - (len(pkt_data) % 4)) % 4
        epb_body = struct.pack("<IIIII", 0, 0, 1000, len(pkt_data), len(pkt_data)) + pkt_data + (b"\x00" * pad)
        total_len = 12 + len(epb_body)
        fp.write(struct.pack("<II", 0x00000006, total_len) + epb_body + struct.pack("<I", total_len + 4))


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "build/fixtures"
    generate_all(target)
    print(f"Generated deterministic fixtures in {target}")
