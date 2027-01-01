#!/usr/bin/env python3
"""Python reader/writer for the .rdnsz reverse-DNS observation format.

Mirrors internal/rdnsz/rdnsz.go:
  magic "RDNSZ\\x01"
  repeated blocks: uint32 LE raw_len, uint32 LE compressed_len, zstd frame
  block = varint delta IPs + flags byte + varint hostname len + templated hostname
  flags: bits 0-2 status, bit 3 fcrdns, bits 4-6 template kind
Template kinds: 0 none, 1 dashed a-b-c-d, 2 dotted a.b.c.d, 3 hex AABBCCDD,
4 reversed d.c.b.a.
"""
from __future__ import annotations

import io
import struct
import subprocess
from pathlib import Path

try:
    import zstandard as _zstd  # type: ignore
except Exception:  # noqa: BLE001
    _zstd = None

MAGIC = b"RDNSZ\x01"
BLOCK_RECORDS = 65536

STATUS_NAMES = ["has_ptr", "nxdomain", "timeout", "servfail", "noerror_empty", "net_error", "refused", "other"]
STATUS_CODES = {n: i for i, n in enumerate(STATUS_NAMES)}
TRANSIENT = {2, 3, 5}
AUTHORITATIVE_NEGATIVE = {1, 4}


def _compress(raw: bytes) -> bytes:
    if _zstd is not None:
        return _zstd.ZstdCompressor(level=3).compress(raw)
    p = subprocess.run(["zstd", "-q", "-c"], input=raw, capture_output=True, check=True)
    return p.stdout


def _decompress(comp: bytes, raw_len: int) -> bytes:
    if _zstd is not None:
        return _zstd.ZstdDecompressor().decompress(comp, max_output_size=raw_len)
    p = subprocess.run(["zstd", "-q", "-d", "-c"], input=comp, capture_output=True, check=True)
    return p.stdout


def ip_to_bytes(ip: int):
    return (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF


def apply_template(hostname: str, ip: int):
    if not hostname:
        return hostname, 0
    a, b, c, d = ip_to_bytes(ip)
    decos = [
        (1, f"{a}-{b}-{c}-{d}"),
        (2, f"{a}.{b}.{c}.{d}"),
        (3, f"{a:02X}{b:02X}{c:02X}{d:02X}"),
        (4, f"{d}.{c}.{b}.{a}"),
    ]
    lower = hostname.lower()
    best = None
    for kind, pat in decos:
        pos = lower.find(pat.lower())
        if pos < 0:
            continue
        if kind == 3:
            after = lower[pos + len(pat): pos + len(pat) + 1]
            before = lower[pos - 1: pos] if pos > 0 else ""
            if (after and after.isalnum()) or (before and before.isalnum()):
                continue
        if best is None or pos < best[0]:
            best = (pos, kind, pat)
    if best is None:
        return hostname, 0
    pos, kind, pat = best
    return hostname[:pos] + "\x00" + hostname[pos + len(pat):], kind


def reconstruct(templated: str, kind: int, ip: int) -> str:
    if not kind or "\x00" not in templated:
        return templated
    a, b, c, d = ip_to_bytes(ip)
    repl = {1: f"{a}-{b}-{c}-{d}", 2: f"{a}.{b}.{c}.{d}",
            3: f"{a:02X}{b:02X}{c:02X}{d:02X}", 4: f"{d}.{c}.{b}.{a}"}.get(kind, "")
    return templated.replace("\x00", repl, 1)


def _uvarint(buf: bytearray, v: int):
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            buf.append(b | 0x80)
        else:
            buf.append(b)
            break


def _read_uvarint(mv: memoryview, off: int):
    shift = 0
    result = 0
    while True:
        b = mv[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7


def encode_records(records) -> bytes:
    """records: iterable of (ip, status_code, hostname, fcrdns). Sorted by ip."""
    out = bytearray(MAGIC)
    block = []
    prev = 0
    started = False

    def flush(block, prev):
        raw = bytearray()
        for ip, status, host, fcr in block:
            _uvarint(raw, ip - prev)
            prev = ip
            flags = status & 0x07
            if fcr:
                flags |= 0x08
            if host:
                tmpl, kind = apply_template(host, ip)
                flags |= (kind & 0x07) << 4
                raw.append(flags)
                hb = tmpl.encode("utf-8", "replace")
                _uvarint(raw, len(hb))
                raw.extend(hb)
            else:
                raw.append(flags)
                _uvarint(raw, 0)
        comp = _compress(bytes(raw))
        out.extend(struct.pack("<II", len(raw), len(comp)))
        out.extend(comp)
        return prev

    for rec in records:
        ip = rec[0]
        if block and ip <= block[-1][0]:
            raise ValueError("records must be sorted by ip")
        block.append(rec)
        if len(block) >= BLOCK_RECORDS:
            prev = flush(block, prev)
            block = []
    if block:
        prev = flush(block, prev)
    return bytes(out)


def iter_records(data_or_path):
    """Yield (ip, status_name, hostname, fcrdns) from a .rdnsz file or bytes."""
    if isinstance(data_or_path, (str, Path)):
        f = open(data_or_path, "rb")
    else:
        f = io.BytesIO(data_or_path)
    with f:
        magic = f.read(len(MAGIC))
        if magic != MAGIC:
            raise ValueError("not an rdnsz file")
        prev = 0
        while True:
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            raw_len, comp_len = struct.unpack("<II", hdr)
            comp = f.read(comp_len)
            raw = _decompress(comp, raw_len)
            mv = memoryview(raw)
            off = 0
            while off < len(mv):
                delta, off = _read_uvarint(mv, off)
                ip = prev + delta
                prev = ip
                flags = mv[off]; off += 1
                hlen, off = _read_uvarint(mv, off)
                hb = bytes(mv[off:off + hlen]); off += hlen
                status = STATUS_NAMES[flags & 0x07]
                fcr = bool(flags & 0x08)
                kind = (flags >> 4) & 0x07
                host = reconstruct(hb.decode("utf-8", "replace"), kind, ip) if hlen else ""
                yield ip, status, host, fcr


def shard_stats(path) -> dict:
    counts = {}
    fc_true = fc_checked = total = 0
    for ip, status, host, fcr in iter_records(path):
        total += 1
        counts[status] = counts.get(status, 0) + 1
        if status == "has_ptr":
            fc_checked += 1
            if fcr:
                fc_true += 1
    return {"total": total, "status_counts": counts, "fcrdns_true": fc_true, "fcrdns_checked": fc_checked}


if __name__ == "__main__":
    import json
    import sys
    if len(sys.argv) < 2:
        print("usage: rdnsz.py <file.rdnsz> [--stats|--dump]")
        sys.exit(2)
    p = sys.argv[1]
    if len(sys.argv) > 2 and sys.argv[2] == "--dump":
        for ip, status, host, fcr in iter_records(p):
            a, b, c, d = ip_to_bytes(ip)
            print(f"{a}.{b}.{c}.{d}\t{status}\t{host}\t{int(fcr)}")
    else:
        print(json.dumps(shard_stats(p), indent=2))
