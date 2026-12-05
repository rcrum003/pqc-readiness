"""Immutable result records shared by every scanner and the report builder."""
from __future__ import annotations

import datetime as _dt
import json
import socket
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .policy import Status

# Usage categories (what the algorithm is doing)
KEY_ESTABLISHMENT = "key-establishment"
SIGNATURE = "signature"
CERTIFICATE = "certificate"
CIPHER = "cipher"
MAC = "mac"
PROTOCOL_VERSION = "protocol-version"


@dataclass(frozen=True)
class Finding:
    host: str
    component: str      # e.g. "tls:443", "sshd", "cert:/etc/letsencrypt/live/x/cert.pem"
    protocol: str       # TLS, SSH, IPsec, PKI, code-signing, WireGuard
    usage: str          # one of the usage constants above
    algorithm: str
    status: Status
    detail: str = ""
    source: str = ""    # tls-scan, ssh-scan, host-collect, cert-scan, traffic

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            host=str(data["host"]),
            component=str(data["component"]),
            protocol=str(data["protocol"]),
            usage=str(data["usage"]),
            algorithm=str(data["algorithm"]),
            status=Status(data["status"]),
            detail=str(data.get("detail", "")),
            source=str(data.get("source", "")),
        )


@dataclass(frozen=True)
class Product:
    host: str
    name: str
    version: str
    pqc_capable: Optional[bool]
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Product":
        pqc = data.get("pqc_capable")
        return cls(
            host=str(data["host"]),
            name=str(data["name"]),
            version=str(data.get("version", "")),
            pqc_capable=None if pqc is None else bool(pqc),
            note=str(data.get("note", "")),
        )


@dataclass(frozen=True)
class ScanResult:
    kind: str
    findings: Sequence[Finding] = field(default_factory=tuple)
    products: Sequence[Product] = field(default_factory=tuple)
    raw: Dict[str, Any] = field(default_factory=dict)
    errors: Sequence[str] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "pqc-audit",
            "tool_version": __version__,
            "kind": self.kind,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "collector_host": socket.gethostname(),
            "findings": [f.to_dict() for f in self.findings],
            "products": [p.to_dict() for p in self.products],
            "errors": list(self.errors),
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
        if data.get("tool") != "pqc-audit":
            raise ValueError("not a pqc-audit result file")
        return cls(
            kind=str(data.get("kind", "unknown")),
            findings=tuple(Finding.from_dict(f) for f in data.get("findings", [])),
            products=tuple(Product.from_dict(p) for p in data.get("products", [])),
            raw=dict(data.get("raw", {})),
            errors=tuple(str(e) for e in data.get("errors", [])),
        )


def merge_results(kind: str, results: Sequence[ScanResult]) -> ScanResult:
    findings: List[Finding] = [f for r in results for f in r.findings]
    products: List[Product] = [p for r in results for p in r.products]
    errors: List[str] = [e for r in results for e in r.errors]
    raw = {k: v for r in results for k, v in r.raw.items()}
    return ScanResult(kind=kind, findings=tuple(findings), products=tuple(products),
                      raw=raw, errors=tuple(errors))


def dump_result(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result.to_dict(), fh, indent=2, sort_keys=False)
        fh.write("\n")


def load_result(path: str) -> ScanResult:
    with open(path, "r", encoding="utf-8") as fh:
        return ScanResult.from_dict(json.load(fh))
