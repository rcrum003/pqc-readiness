"""Merge scan results into the inventory, product list, and mitigation plan (POA&M).

Outputs (guidance steps 1, 4, 5, 6):
  inventory.csv        every algorithm usage found, with owner and priority
  products.csv         make/model/patch level, PQC capability, owner
  mitigation_plan.csv  one row per affected component, highest priority first
  summary.md           counts and the top of the plan
"""
from __future__ import annotations

import csv
import datetime as _dt
import os
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from .assets import UNKNOWN_ASSET, Asset, lookup
from .models import CERTIFICATE, CIPHER, KEY_ESTABLISHMENT, MAC, PROTOCOL_VERSION, SIGNATURE, Finding, Product
from .policy import SEVERITY, Status, worst

STATUS_WEIGHT = {Status.DEPRECATED: 40, Status.NOT_APPROVED: 30, Status.UNKNOWN: 20,
                 Status.CNSA1: 20, Status.PQ_TRANSITIONAL: 10, Status.CNSA2: 0}
USAGE_WEIGHT = {KEY_ESTABLISHMENT: 10, CERTIFICATE: 5, SIGNATURE: 5, PROTOCOL_VERSION: 5}
CRIT_WEIGHT = {"high": 15, "medium": 5, "low": 0}
ACTIONABLE = frozenset(s for s in Status if s != Status.CNSA2)

ACTIONS: Dict[Tuple[str, str], str] = {
    ("TLS", PROTOCOL_VERSION): "Enable TLS 1.3; disable TLS 1.0/1.1 "
                               "(keep TLS 1.2 only with CNSA 1.0 suites).",
    ("TLS", KEY_ESTABLISHMENT): "Set groups to SecP384r1MLKEM1024 (or MLKEM1024) with secp384r1 fallback "
                                "(OpenSSL >= 3.5); remove x25519/secp256r1/ffdhe2048.",
    ("TLS", CIPHER): "TLS 1.3: TLS_AES_256_GCM_SHA384 only. TLS 1.2: ECDHE-ECDSA/RSA-AES256-GCM-SHA384.",
    ("PKI", CERTIFICATE): "Reissue on P-384 or RSA-3072+ with SHA-384 now; plan ML-DSA-87 once the CA supports it.",
    ("PKI", SIGNATURE): "Reissue with a SHA-384 (or ML-DSA-87) signature; update chain/trust anchors.",
    ("SSH", KEY_ESTABLISHMENT): "KexAlgorithms mlkem768x25519-sha256 (OpenSSH >= 9.9) then "
                                "ecdh-sha2-nistp384, diffie-hellman-group16/18-sha512.",
    ("SSH", SIGNATURE): "Use ecdsa-sha2-nistp384 or RSA-3072+ (rsa-sha2-512) host/user keys; "
                        "retire ed25519/P-256/ssh-rsa.",
    ("SSH", CIPHER): "Ciphers aes256-gcm@openssh.com,aes256-ctr.",
    ("SSH", MAC): "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-512.",
    ("IPsec", KEY_ESTABLISHMENT): "Proposals with ecp384/modp3072+ now; add ML-KEM-1024 via RFC 9370 "
                                  "(strongSwan >= 6). Remove groups 1/2/5/14/19/22-24.",
    ("IPsec", CIPHER): "Use aes256gcm16 (ESP) / aes256 with prfsha384 (IKE).",
    ("IPsec", MAC): "Use sha384/sha512 integrity and PRF.",
    ("WireGuard", KEY_ESTABLISHMENT): "Add a PresharedKey per peer as interim PQ hardening; plan a PQC-capable VPN.",
    ("WireGuard", CIPHER): "Protocol-fixed; mitigate via segmentation/isolation and plan replacement.",
    ("code-signing", SIGNATURE): "Vendor-controlled repo key: track vendor PQC signing roadmap; "
                                 "remove unused keyrings. Own keys: move to RSA-3072+/P-384, "
                                 "LMS/ML-DSA when available.",
}
DEFAULT_ACTION = "Review and replace with CNSA-approved algorithm; if not possible, isolate and add to POA&M."


@dataclass(frozen=True)
class Row:
    finding: Finding
    asset: Asset
    priority: int


def score(f: Finding, asset: Asset) -> int:
    pts = STATUS_WEIGHT[f.status] + USAGE_WEIGHT.get(f.usage, 0) + CRIT_WEIGHT.get(asset.criticality, 5)
    pts += 15 if asset.internet_facing else 0
    pts += 15 if asset.long_term_data else 0
    pts += 10 if asset.widely_depended else 0
    return pts if f.status in ACTIONABLE else 0


def build_rows(findings: Sequence[Finding], assets: Dict[str, Asset]) -> List[Row]:
    unique = list(dict.fromkeys(findings))  # drop exact duplicates, keep order
    rows = []
    for f in unique:
        asset = lookup(assets, f.host) or UNKNOWN_ASSET
        rows.append(Row(f, asset, score(f, asset)))
    return sorted(rows, key=lambda r: (-r.priority, r.finding.host, r.finding.component, r.finding.algorithm))


def suggested_action(protocol: str, usage: str) -> str:
    if protocol == "TLS" and usage in (CERTIFICATE, SIGNATURE):
        protocol = "PKI"
    return ACTIONS.get((protocol, usage), DEFAULT_ACTION)


def plan_items(rows: Sequence[Row]) -> List[Dict[str, str]]:
    groups: Dict[Tuple[str, str, str], List[Row]] = {}
    for r in rows:
        if r.finding.status not in ACTIONABLE:
            continue
        key = (r.finding.host, r.finding.component, r.finding.usage)
        groups.setdefault(key, []).append(r)
    items = []
    for (host, comp, usage), rs in groups.items():
        f0, asset = rs[0].finding, rs[0].asset
        status = worst(r.finding.status for r in rs)
        algs = sorted({r.finding.algorithm for r in rs if r.finding.status == status})
        items.append({
            "priority": str(max(r.priority for r in rs)),
            "host": host, "component": comp, "protocol": f0.protocol, "usage": usage,
            "worst_status": status.value, "affected_algorithms": "; ".join(algs),
            "product": asset.product, "owner": asset.owner or "UNASSIGNED",
            "mission_criticality": asset.criticality,
            "internet_facing": "yes" if asset.internet_facing else "no",
            "long_term_data": "yes" if asset.long_term_data else "no",
            "proposed_path": suggested_action(f0.protocol, usage),
            "milestone_date": "", "poam_status": "open", "source": f0.source,
        })
    items.sort(key=lambda i: (-int(i["priority"]), -SEVERITY[Status(i["worst_status"])], i["host"]))
    return [{"poam_id": "PQC-%04d" % n, **item} for n, item in enumerate(items, start=1)]


def product_items(products: Sequence[Product], assets: Dict[str, Asset]) -> List[Dict[str, str]]:
    out = []
    for p in dict.fromkeys(products):
        asset = lookup(assets, p.host) or UNKNOWN_ASSET
        capable = {True: "yes", False: "no", None: "unknown"}[p.pqc_capable]
        out.append({"host": p.host, "product": p.name, "version": p.version, "pqc_capable": capable,
                    "note": p.note, "owner": asset.owner or "UNASSIGNED", "asset_product": asset.product})
    return sorted(out, key=lambda i: (i["pqc_capable"] != "no", i["host"], i["product"]))


def _cell(value: str) -> str:
    """Neutralise spreadsheet formulas in untrusted text (key comments, cert subjects)."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _write_csv(path: str, rows: List[Dict[str, str]], fields: Sequence[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(fields), extrasaction="ignore")
        writer.writeheader()
        writer.writerows({k: _cell(str(v)) for k, v in row.items()} for row in rows)


INVENTORY_FIELDS = ("priority", "host", "owner", "asset_product", "criticality", "internet_facing",
                    "long_term_data", "widely_depended", "flagged", "protocol", "component", "usage",
                    "algorithm", "status", "detail", "source")
PLAN_FIELDS = ("poam_id", "priority", "host", "component", "protocol", "usage", "worst_status",
               "affected_algorithms", "product", "owner", "mission_criticality", "internet_facing",
               "long_term_data", "proposed_path", "milestone_date", "poam_status", "source")
PRODUCT_FIELDS = ("host", "product", "version", "pqc_capable", "note", "owner", "asset_product")


def inventory_dicts(rows: Sequence[Row]) -> List[Dict[str, str]]:
    yn = {True: "yes", False: "no"}
    return [{
        "priority": str(r.priority), "host": r.finding.host, "owner": r.asset.owner or "UNASSIGNED",
        "asset_product": r.asset.product, "criticality": r.asset.criticality,
        "internet_facing": yn[r.asset.internet_facing], "long_term_data": yn[r.asset.long_term_data],
        "widely_depended": yn[r.asset.widely_depended], "flagged": yn[r.asset.flagged],
        "protocol": r.finding.protocol, "component": r.finding.component, "usage": r.finding.usage,
        "algorithm": r.finding.algorithm, "status": r.finding.status.value, "detail": r.finding.detail,
        "source": r.finding.source,
    } for r in rows]


def summary_markdown(rows: Sequence[Row], plan: Sequence[Dict[str, str]], products: Sequence[Dict[str, str]],
                     assets: Dict[str, Asset], errors: Sequence[str], top: int = 20) -> str:
    today = _dt.date.today().isoformat()
    by_status = Counter(r.finding.status.value for r in rows)
    hosts = sorted({r.finding.host for r in rows})
    unowned = sorted({r.finding.host for r in rows if r.asset is UNKNOWN_ASSET})
    flagged = sorted({r.finding.host for r in rows if r.asset.flagged})
    no_upgrade = [p for p in products if p["pqc_capable"] == "no"]
    lines = [
        "# PQC readiness summary (%s)" % today, "",
        "Scored against CNSA 2.0 (target) and CNSA 1.0 (interim) per NSA PP-26-4956.", "",
        "## Coverage", "",
        "- Hosts with findings: %d" % len(hosts),
        "- Hosts flagged for priority (long-term data + critical/internet-facing/widely depended): %s"
        % (", ".join(flagged) or "none (fill in assets.csv)"),
        "- Hosts missing from assets.csv (no owner): %s" % (", ".join(unowned) or "none"), "",
        "## Algorithm usages by status", "",
        "| status | count |", "|---|---|",
    ]
    lines += ["| %s | %d |" % (s.value, by_status.get(s.value, 0)) for s in
              sorted(Status, key=lambda s: -SEVERITY[s])]
    lines += ["", "## Top %d mitigation items" % min(top, len(plan)), "",
              "| id | pri | host | component | status | algorithms | owner |", "|---|---|---|---|---|---|---|"]
    for item in plan[:top]:
        algs = item["affected_algorithms"]
        algs = algs if len(algs) <= 60 else algs[:57] + "..."
        lines.append("| %s | %s | %s | %s | %s | %s | %s |" % (
            item["poam_id"], item["priority"], item["host"], item["component"], item["worst_status"],
            algs, item["owner"]))
    lines += ["", "## Products without a PQC-capable version (%d)" % len(no_upgrade), ""]
    lines += ["- %s: %s %s (%s)" % (p["host"], p["product"], p["version"], p["note"]) for p in no_upgrade] or ["- none"]
    if errors:
        lines += ["", "## Collection errors / gaps", ""] + ["- %s" % e for e in errors]
    return "\n".join(lines) + "\n"


def write_report(findings: Sequence[Finding], products: Sequence[Product], assets: Dict[str, Asset],
                 out_dir: str, errors: Sequence[str] = ()) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    rows = build_rows(findings, assets)
    plan = plan_items(rows)
    prods = product_items(products, assets)
    paths = {name: os.path.join(out_dir, name) for name in
             ("inventory.csv", "products.csv", "mitigation_plan.csv", "summary.md")}
    _write_csv(paths["inventory.csv"], inventory_dicts(rows), INVENTORY_FIELDS)
    _write_csv(paths["products.csv"], prods, PRODUCT_FIELDS)
    _write_csv(paths["mitigation_plan.csv"], plan, PLAN_FIELDS)
    with open(paths["summary.md"], "w", encoding="utf-8") as fh:
        fh.write(summary_markdown(rows, plan, prods, assets, errors))
    return paths


def count_at_or_above(findings: Sequence[Finding], threshold: Optional[Status]) -> int:
    if threshold is None:
        return 0
    return sum(1 for f in findings if SEVERITY[f.status] >= SEVERITY[threshold] and f.status != Status.UNKNOWN)
