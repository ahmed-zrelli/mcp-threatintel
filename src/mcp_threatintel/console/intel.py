"""Threat-intel pages of the dashboard: read-only queries on the PC's SQLite cache, and the HIBP range proxy.

The cache is opened read-only (``mode=ro``): the dashboard can never change it. The HIBP password check
uses k-anonymity end to end: the browser hashes the password, sends only the first 5 hex characters of
the SHA-1 here, and matches the returned suffixes itself, so neither the password nor its full hash
leaves the browser.
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from pathlib import Path

import httpx

from .. import db

HIBP_RANGE = "https://api.pwnedpasswords.com/range/{}"
_PREFIX = re.compile(r"^[0-9A-F]{5}$")


def db_path() -> str:
    return os.getenv("DB_PATH") or str(Path.cwd() / "data" / "threatintel.db")


def _ro() -> sqlite3.Connection:
    path = Path(db_path()).resolve()
    if not path.exists():
        raise FileNotFoundError(f"threat-intel cache not found at {path} (run the poller once)")
    conn = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _clean(rows) -> list[dict]:
    return [{k: v for k, v in dict(r).items() if k != "raw_json"} for r in rows]


def feeds() -> dict:
    conn = _ro()
    try:
        return {"feeds": db.get_feed_status(conn), "stats": db.get_db_stats(conn)}
    finally:
        conn.close()


def search(indicator: str) -> dict:
    indicator = indicator.strip()[:500]
    start = time.perf_counter()
    conn = _ro()
    try:
        matches = db.lookup_indicator(conn, indicator)
        pulses = db.lookup_indicator_in_pulses(conn, indicator)
        cve = db.lookup_cve(conn, indicator) if indicator.upper().startswith("CVE-") else None
    finally:
        conn.close()
    return {
        "indicator": indicator,
        "malicious": bool(matches or pulses),
        "sources": sorted({m.get("source") for m in matches if m.get("source")} | ({"otx"} if pulses else set())),
        "matches": _clean(matches[:10]),
        "pulses": [{k: p.get(k) for k in ("name", "author", "created", "tags")} for p in pulses[:5]],
        "cve": {k: v for k, v in cve.items() if k != "raw_json"} if cve else None,
        "ms": round((time.perf_counter() - start) * 1000, 1),
    }


def recent(hours: int = 24, limit: int = 25) -> list[dict]:
    conn = _ro()
    try:
        return _clean(db.get_recent_iocs(conn, hours=max(1, min(hours, 168)))[:limit])
    finally:
        conn.close()


def kev(limit: int = 10) -> list[dict]:
    conn = _ro()
    try:
        rows = conn.execute(
            "SELECT cve_id, vendor, product, vulnerability_name, date_added, known_ransomware "
            "FROM vulnerabilities ORDER BY date_added DESC, cve_id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


async def hibp_range(prefix: str) -> str:
    prefix = prefix.upper()
    if not _PREFIX.match(prefix):
        raise ValueError("send the first 5 hex characters of the SHA-1 only")
    async with httpx.AsyncClient(timeout=10, headers={"User-Agent": "mcp-threatintel-console",
                                                      "Add-Padding": "true"}) as http:
        r = await http.get(HIBP_RANGE.format(prefix))
        r.raise_for_status()
        return r.text
