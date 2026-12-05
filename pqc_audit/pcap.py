"""Minimal pure-Python pcap / pcapng reader with TCP stream reassembly.

Only what passive crypto detection needs: the first few KB of each TCP
direction, so handshakes (cleartext) can be parsed. No third-party deps.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Iterator, List, Optional, Tuple

STREAM_LIMIT = 16 * 1024      # handshakes (incl. a TLS 1.2 cert chain) fit easily
MAX_FLOWS = 200_000           # only TLS/SSH flows keep buffers, so memory stays bounded
MAX_RECORD = 16 * 1024 * 1024 # larger pcap records / pcapng blocks mean a corrupt file

FlowKey = Tuple[str, int, str, int]


@dataclass(frozen=True)
class Segment:
    key: FlowKey      # (src, sport, dst, dport)
    seq: int
    syn: bool
    ack: bool
    payload: bytes


# --- file formats -----------------------------------------------------------
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


def iter_frames(path: str) -> Iterator[Tuple[int, bytes]]:
    """Yield (linktype, frame_bytes) from a pcap or pcapng file."""
    with open(path, "rb") as fh:
        magic = fh.read(4)
        if magic in _PCAP_MAGIC:
            yield from _iter_pcap(fh, _PCAP_MAGIC[magic])
        elif magic == _PCAPNG_SHB:
            fh.seek(0)
            yield from _iter_pcapng(fh)
        else:
            raise ValueError("%s: not a pcap/pcapng file" % path)


def _iter_pcap(fh, endian: str) -> Iterator[Tuple[int, bytes]]:
    header = fh.read(20)
    if len(header) < 20:
        return
    linktype = struct.unpack(endian + "I", header[16:20])[0] & 0x0FFFFFFF
    while True:
        rec = fh.read(16)
        if len(rec) < 16:
            return
        incl_len = struct.unpack(endian + "I", rec[8:12])[0]
        if incl_len > MAX_RECORD:
            raise ValueError("corrupt pcap: record length %d" % incl_len)
        data = fh.read(incl_len)
        if len(data) < incl_len:
            return
        yield linktype, data


def _check_block(blen: int) -> None:
    if blen < 12 or blen > MAX_RECORD:
        raise ValueError("corrupt pcapng: block length %d" % blen)


def _iter_pcapng(fh) -> Iterator[Tuple[int, bytes]]:
    endian = "<"
    linktypes: List[int] = []
    while True:
        head = fh.read(8)
        if len(head) < 8:
            return
        if head[:4] == _PCAPNG_SHB:
            bom = fh.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack(endian + "I", head[4:8])[0]
            _check_block(blen)
            fh.read(blen - 12)
            linktypes = []
            continue
        btype, blen = struct.unpack(endian + "II", head)
        _check_block(blen)
        body = fh.read(blen - 8)
        if btype == 1 and len(body) >= 2:          # Interface Description
            linktypes.append(struct.unpack(endian + "H", body[:2])[0])
        elif btype == 6 and len(body) >= 20:       # Enhanced Packet
            iface, _hi, _lo, cap_len, _orig = struct.unpack(endian + "IIIII", body[:20])
            lt = linktypes[iface] if iface < len(linktypes) else 1
            yield lt, body[20:20 + cap_len]
        elif btype == 3 and len(body) >= 4:        # Simple Packet
            yield (linktypes[0] if linktypes else 1), body[4:blen - 12]


# --- link / network / transport ---------------------------------------------
def _ip_payload(linktype: int, frame: bytes) -> Optional[bytes]:
    if linktype == 1:                                   # Ethernet
        off, etype = 14, struct.unpack(">H", frame[12:14])[0] if len(frame) >= 14 else 0
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:
            etype = struct.unpack(">H", frame[off + 2:off + 4])[0]
            off += 4
        return frame[off:] if etype in (0x0800, 0x86DD) else None
    if linktype in (0, 108):                            # BSD loopback / OpenBSD loop
        return frame[4:]
    if linktype in (12, 14, 101, 228, 229):             # raw IP
        return frame
    if linktype == 113:                                 # Linux SLL
        return frame[16:]
    if linktype == 276:                                 # Linux SLL2
        return frame[20:]
    return None


def _ip_to_str(raw: bytes) -> str:
    if len(raw) == 4:
        return ".".join(str(b) for b in raw)
    words = struct.unpack(">8H", raw)
    return ":".join("%x" % w for w in words)


def parse_segment(linktype: int, frame: bytes) -> Optional[Segment]:
    ip = _ip_payload(linktype, frame)
    if not ip:
        return None
    version = ip[0] >> 4
    if version == 4 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        if ip[9] != 6 or (struct.unpack(">H", ip[6:8])[0] & 0x1FFF):
            return None
        src, dst, tcp = _ip_to_str(ip[12:16]), _ip_to_str(ip[16:20]), ip[ihl:total or None]
    elif version == 6 and len(ip) >= 40:
        nxt, off = ip[6], 40
        while nxt in (0, 43, 60) and len(ip) >= off + 8:
            nxt, off = ip[off], off + (ip[off + 1] + 1) * 8
        if nxt != 6:
            return None
        plen = struct.unpack(">H", ip[4:6])[0]
        src, dst, tcp = _ip_to_str(ip[8:24]), _ip_to_str(ip[24:40]), ip[off:40 + plen]
    else:
        return None
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack(">HHI", tcp[:8])
    doff = (tcp[12] >> 4) * 4
    flags = tcp[13]
    return Segment((src, sport, dst, dport), seq, bool(flags & 0x02), bool(flags & 0x10), tcp[doff:])


# --- reassembly -------------------------------------------------------------
StreamKey = Tuple[str, int, str, int, int]   # (src, sport, dst, dport, connection generation)


@dataclass
class _Dir:
    """Mutable per-direction reassembly buffer (internal to reassemble())."""
    isn: Optional[int]
    segs: Dict[int, bytes]
    size: int
    syn_only: bool
    ignore: bool = False


def _looks_crypto(payload: bytes) -> bool:
    return (len(payload) >= 3 and payload[0] == 0x16 and payload[1] == 0x03) or payload.startswith(b"SSH-")


def reassemble(path: str) -> Tuple[Dict[StreamKey, bytes], Dict[StreamKey, bool]]:
    """Return ({direction_key+gen: first bytes}, {direction_key+gen: sent_bare_syn}).

    A new SYN on a 4-tuple that already carried data starts a new generation,
    so reused ports do not merge two connections. Only directions whose first
    payload looks like TLS or SSH are buffered.
    """
    dirs: Dict[StreamKey, _Dir] = {}
    gen: Dict[FlowKey, int] = {}
    for linktype, frame in iter_frames(path):
        seg = parse_segment(linktype, frame)
        if seg is None:
            continue
        g = gen.get(seg.key, 0)
        d = dirs.get(seg.key + (g,))
        if seg.syn and d is not None and _is_new_connection(d, seg):
            g = gen[seg.key] = g + 1
            d = None
        if d is None:
            if len(dirs) >= MAX_FLOWS:
                continue
            gen.setdefault(seg.key, g)
            d = dirs[seg.key + (g,)] = _Dir(None, {}, 0, False)
        if seg.syn:
            d.isn = (seg.seq + 1) & 0xFFFFFFFF
            d.syn_only = d.syn_only or not seg.ack
        _add_payload(d, seg)
    streams = {k: _assemble(d) for k, d in dirs.items() if d.segs and not d.ignore}
    return streams, {k: d.syn_only for k, d in dirs.items()}


def _is_new_connection(d: _Dir, seg: Segment) -> bool:
    """A SYN with a different ISN than this direction already saw (retransmits keep the ISN)."""
    if d.isn is not None:
        return d.isn != (seg.seq + 1) & 0xFFFFFFFF
    return bool(d.segs) or d.ignore


def _add_payload(d: _Dir, seg: Segment) -> None:
    if not seg.payload or d.ignore or d.size >= STREAM_LIMIT or seg.seq in d.segs:
        return
    first = d.isn is not None and seg.seq == d.isn
    if first and not _looks_crypto(seg.payload):
        d.ignore = True          # not TLS/SSH: drop the buffer, keep memory flat
        d.segs.clear()
        return
    d.segs[seg.seq] = seg.payload
    d.size += len(seg.payload)


def _assemble(d: _Dir) -> bytes:
    start = d.isn if d.isn is not None else min(d.segs)
    out = bytearray()
    cur = start
    for seq in sorted(d.segs, key=lambda s: (s - start) & 0xFFFFFFFF):
        rel = (seq - cur) & 0xFFFFFFFF
        data = d.segs[seq]
        if rel > 0x7FFFFFFF:                 # overlaps already-assembled bytes
            overlap = (cur - seq) & 0xFFFFFFFF
            data = data[overlap:] if overlap < len(data) else b""
            rel = 0
        if rel != 0:
            break                            # gap: stop at first missing byte
        out += data
        cur = (cur + len(data)) & 0xFFFFFFFF
        if len(out) >= STREAM_LIMIT:
            break
    return bytes(out)
