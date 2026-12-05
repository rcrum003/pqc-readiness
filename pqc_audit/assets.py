"""Asset register: owners and risk flags the scanners cannot discover (guidance step 1)."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from typing import Dict, Optional

CRITICALITY = ("high", "medium", "low")
TRUE_VALUES = ("y", "yes", "true", "1", "x")
FIELDS = ("host", "aliases", "owner", "product", "criticality", "internet_facing",
          "long_term_data", "widely_depended", "notes")


@dataclass(frozen=True)
class Asset:
    host: str
    owner: str = ""
    product: str = ""
    criticality: str = "medium"
    internet_facing: bool = False
    long_term_data: bool = False
    widely_depended: bool = False
    notes: str = ""

    @property
    def flagged(self) -> bool:
        """Guidance step 1: long-term data AND (mission critical / internet-facing / widely depended)."""
        return self.long_term_data and (
            self.criticality == "high" or self.internet_facing or self.widely_depended)


UNKNOWN_ASSET = Asset(host="", owner="", criticality="medium")


def _flag(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in TRUE_VALUES


def load_assets(path: Optional[str]) -> Dict[str, Asset]:
    """Load assets.csv -> {lowercased host or alias: Asset}."""
    if not path:
        return {}
    out: Dict[str, Asset] = {}
    with open(path, newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        missing = {"host"} - set(reader.fieldnames or [])
        if missing:
            raise ValueError("%s: missing required column(s): %s" % (path, ", ".join(sorted(missing))))
        for lineno, row in enumerate(reader, start=2):
            host = (row.get("host") or "").strip()
            if not host or host.startswith("#"):
                continue
            crit = (row.get("criticality") or "medium").strip().lower()
            if crit not in CRITICALITY:
                raise ValueError("%s:%d: criticality must be one of %s" % (path, lineno, "/".join(CRITICALITY)))
            asset = Asset(
                host=host, owner=(row.get("owner") or "").strip(), product=(row.get("product") or "").strip(),
                criticality=crit, internet_facing=_flag(row.get("internet_facing")),
                long_term_data=_flag(row.get("long_term_data")),
                widely_depended=_flag(row.get("widely_depended")), notes=(row.get("notes") or "").strip(),
            )
            names = [host] + [a.strip() for a in (row.get("aliases") or "").split(";") if a.strip()]
            for name in names:
                out[name.lower()] = asset
    return out


def lookup(assets: Dict[str, Asset], host: str) -> Optional[Asset]:
    return assets.get(host.lower()) or assets.get(host.lower().split(":")[0])
