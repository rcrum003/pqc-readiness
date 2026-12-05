"""Parse cleartext TLS handshake messages from a reassembled TCP byte stream."""
from __future__ import annotations

import base64
import os
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .policy import TLS_GROUP_CODES, tls12_key_exchange

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x0000: "TLS_NULL_WITH_NULL_NULL", 0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
}


def cipher_name(code: int) -> str:
    return CIPHER_SUITES.get(code, "0x%04X" % code)


def group_name(code: int) -> str:
    return TLS_GROUP_CODES.get(code, "group-0x%04X" % code)


def is_grease(code: int) -> bool:
    return (code & 0x0F0F) == 0x0A0A and (code >> 8) == (code & 0xFF)


@dataclass(frozen=True)
class ClientHello:
    sni: str
    versions: Tuple[str, ...]
    groups: Tuple[str, ...]
    key_shares: Tuple[str, ...]


@dataclass(frozen=True)
class ServerHandshake:
    version: str
    cipher: str
    group: Optional[str]          # TLS 1.3 key_share or TLS 1.2 ECDHE named curve
    dh_bits: Optional[int]        # TLS 1.2 DHE prime size
    leaf_pem: Optional[str]       # TLS <= 1.2 only (cert is cleartext)
    hrr: bool


def looks_like_tls(data: bytes) -> bool:
    return len(data) >= 6 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04


def handshake_messages(data: bytes) -> List[Tuple[int, bytes]]:
    """Concatenate handshake records and split into (type, body) messages."""
    hs = bytearray()
    pos = 0
    while pos + 5 <= len(data):
        ctype = data[pos]
        length = struct.unpack(">H", data[pos + 3:pos + 5])[0]
        if ctype == 22:
            hs += data[pos + 5:pos + 5 + length]
        elif ctype != 20:            # stop at alert / application data (encrypted)
            break
        pos += 5 + length
    msgs = []
    p = 0
    while p + 4 <= len(hs):
        mtype = hs[p]
        mlen = int.from_bytes(hs[p + 1:p + 4], "big")
        if p + 4 + mlen > len(hs):
            break
        msgs.append((mtype, bytes(hs[p + 4:p + 4 + mlen])))
        p += 4 + mlen
    return msgs


def _extensions(body: bytes, pos: int) -> List[Tuple[int, bytes]]:
    if pos + 2 > len(body):
        return []
    end = pos + 2 + struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    out = []
    while pos + 4 <= min(end, len(body)):
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        out.append((etype, body[pos + 4:pos + 4 + elen]))
        pos += 4 + elen
    return out


def _u16_list(data: bytes) -> List[int]:
    return [struct.unpack(">H", data[i:i + 2])[0] for i in range(0, len(data) - 1, 2)]


# Truncated / malformed handshakes raise one of these; callers skip the flow.
PARSE_ERRORS = (IndexError, struct.error, ValueError, UnicodeDecodeError)


def parse_client_hello(body: bytes) -> ClientHello:
    pos = 2 + 32
    pos += 1 + body[pos]                                        # session id
    pos += 2 + struct.unpack(">H", body[pos:pos + 2])[0]        # cipher suites
    pos += 1 + body[pos]                                        # compression
    sni, versions, groups, shares = "", [], [], []
    for etype, ext in _extensions(body, pos):
        if etype == 0 and len(ext) > 5:
            sni = ext[5:5 + struct.unpack(">H", ext[3:5])[0]].decode("ascii", errors="replace")
        elif etype == 10 and len(ext) >= 2:
            groups = [group_name(g) for g in _u16_list(ext[2:]) if not is_grease(g)]
        elif etype == 43 and ext:
            versions = [VERSIONS.get(v, hex(v)) for v in _u16_list(ext[1:]) if not is_grease(v)]
        elif etype == 51 and len(ext) >= 2:
            p = 2
            while p + 4 <= len(ext):
                g, klen = struct.unpack(">HH", ext[p:p + 4])
                if not is_grease(g):
                    shares.append(group_name(g))
                p += 4 + klen
    if not versions:
        versions = [VERSIONS.get(struct.unpack(">H", body[:2])[0], "unknown")]
    return ClientHello(sni, tuple(versions), tuple(groups), tuple(shares))


def _der_to_pem(der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(lines)


def parse_server_flight(msgs: List[Tuple[int, bytes]]) -> Optional[ServerHandshake]:
    hellos = [b for t, b in msgs if t == 2]
    if not hellos:
        return None
    body = hellos[-1]
    hrr = body[2:34] == HRR_RANDOM
    version = VERSIONS.get(struct.unpack(">H", body[:2])[0], "unknown")
    pos = 34 + 1 + body[34]
    cipher = cipher_name(struct.unpack(">H", body[pos:pos + 2])[0])
    group = None
    for etype, ext in _extensions(body, pos + 3):
        if etype == 43 and len(ext) >= 2:
            version = VERSIONS.get(struct.unpack(">H", ext[:2])[0], version)
        elif etype == 51 and len(ext) >= 2:
            group = group_name(struct.unpack(">H", ext[:2])[0])
    leaf_pem, dh_bits = None, None
    for mtype, mbody in msgs:
        if mtype == 11 and version != "TLSv1.3" and len(mbody) > 6:
            clen = int.from_bytes(mbody[3:6], "big")
            leaf_pem = _der_to_pem(mbody[6:6 + clen])
        elif mtype == 12 and version != "TLSv1.3":
            kx = tls12_key_exchange(cipher)
            if kx == "ECDHE" and len(mbody) >= 3 and mbody[0] == 3:
                group = group_name(struct.unpack(">H", mbody[1:3])[0])
            elif kx == "DHE" and len(mbody) >= 2:
                plen = struct.unpack(">H", mbody[:2])[0]
                prime = mbody[2:2 + plen].lstrip(b"\x00")
                dh_bits = len(prime) * 8
    return ServerHandshake(version, cipher, group, dh_bits, leaf_pem, hrr)


# --- probe ClientHello (discovery) -------------------------------------------
_PROBE_SUITES = (0x1302, 0x1301, 0x1303, 0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
                 0x009F, 0x009E, 0x009D, 0x009C, 0x0035, 0x002F, 0x000A)
_PROBE_GROUPS = (0x11EC, 0x001D, 0x0017, 0x0018, 0x0019, 0x0100)
_PROBE_SIGALGS = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0201)


def _ext(etype: int, body: bytes) -> bytes:
    return struct.pack(">HH", etype, len(body)) + body


def _u16_vector(values: Tuple[int, ...]) -> bytes:
    return struct.pack(">H", 2 * len(values)) + b"".join(struct.pack(">H", v) for v in values)


def build_client_hello(sni: Optional[str] = None) -> bytes:
    """A broad TLS 1.2/1.3 ClientHello record. Only used to see whether a port answers TLS."""
    exts = b""
    if sni:
        name = sni.encode("idna")
        exts += _ext(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
    exts += _ext(10, _u16_vector(_PROBE_GROUPS))                          # supported_groups
    exts += _ext(11, b"\x01\x00")                                         # ec_point_formats: uncompressed
    exts += _ext(13, _u16_vector(_PROBE_SIGALGS))                         # signature_algorithms
    exts += _ext(43, b"\x04\x03\x04\x03\x03")                             # TLS 1.3, 1.2
    share = os.urandom(32)                                                # any 32 bytes is a valid X25519 key
    exts += _ext(51, struct.pack(">HHH", 36, 0x001D, 32) + share)
    suites = b"".join(struct.pack(">H", c) for c in _PROBE_SUITES)
    body = (struct.pack(">H", 0x0303) + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack(">H", len(suites)) + suites + b"\x01\x00" + struct.pack(">H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack(">BHH", 22, 0x0301, len(hs)) + hs


def is_tls_response(data: bytes) -> bool:
    """Handshake (0x16) or alert (0x15) record with a TLS/SSL 3.x version: the port speaks TLS."""
    return len(data) >= 3 and data[0] in (0x15, 0x16) and data[1] == 0x03 and data[2] <= 0x04
