#!/usr/bin/env python3
"""Regenerate profinet/vendors.py from the PI Manufacturer ID table.

Source of truth: the XML table PI publishes (linked from
https://www.profibus.com/products/vendor-id):

    https://www.profibus.com/IM/Man_ID_Table.xml

Usage:
    python tools/update_vendors.py                   # download and rewrite vendors.py
    python tools/update_vendors.py Man_ID_Table.xml  # use a local copy
    python tools/update_vendors.py --check           # exit 1 if vendors.py is out of date

Only the standard library is used. The input is treated as untrusted: DTDs and
entities are rejected, the size is capped, IDs must be integers in 0..0xFFFF and
names are whitespace-normalised with control characters removed. Output is
deterministic (sorted by ID). Everything in vendors.py from the first function
definition onward is preserved verbatim, so the public API does not change.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET  # nosec B405  (DOCTYPE/ENTITY rejected before parsing)
from pathlib import Path

DEFAULT_URL = "https://www.profibus.com/IM/Man_ID_Table.xml"
VENDORS_PY = Path(__file__).resolve().parent.parent / "profinet" / "vendors.py"
MAX_BYTES = 16 * 1024 * 1024
FUNC_MARKER = "\n\ndef get_vendor_name("

_CTRL_RE = re.compile("[\x00-\x1f\x7f-\x9f  ]")
_WS_RE = re.compile(r"\s+")
_DOCTYPE_RE = re.compile(rb"<!(DOCTYPE|ENTITY)", re.IGNORECASE)
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


class VendorTableError(Exception):
    """Raised when the PI table cannot be parsed or fails validation."""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def py_str(value: str) -> str:
    """Python string literal matching what `ruff format` emits (fewest escapes)."""
    quote = "'" if '"' in value and "'" not in value else '"'
    return quote + value.replace("\\", "\\\\").replace(quote, "\\" + quote) + quote


def clean_name(raw: str | None) -> str:
    """Normalise a vendor name: drop control chars, collapse whitespace."""
    if not raw:
        return ""
    text = "".join(c if c.isprintable() else " " for c in raw)
    return _WS_RE.sub(" ", _CTRL_RE.sub(" ", text)).strip()


def parse_man_id_table(data: bytes) -> tuple[dict[int, str], str, str]:
    """Parse Man_ID_Table.xml bytes into (vendor_map, version, release_date).

    Raises VendorTableError for oversized input, DTD/entity declarations,
    malformed XML, or a missing version/date. Entries with an invalid ID or an
    empty name are skipped; for duplicate IDs the first entry wins.
    """
    if len(data) > MAX_BYTES:
        raise VendorTableError("input too large")
    if _DOCTYPE_RE.search(data):
        raise VendorTableError("DOCTYPE/ENTITY declarations are not allowed")
    try:
        root = ET.fromstring(data)  # nosec B314
    except ET.ParseError as exc:
        raise VendorTableError(f"malformed XML: {exc}") from exc

    version = date = ""
    vendors: dict[int, str] = {}
    for el in root.iter():
        name = _local(el.tag)
        if name == "DocumentInfo":
            version = (el.get("Version") or "").strip()
            date = (el.get("ReleaseDate") or "").strip()
        elif name == "Manufacturer":
            id_text = (el.get("ID") or "").strip()
            if not id_text.isascii() or not id_text.isdigit():
                continue
            vid = int(id_text)
            if not 0 <= vid <= 0xFFFF:
                continue
            vname = ""
            for child in el.iter():
                if _local(child.tag) == "ManufacturerName":
                    vname = clean_name(child.text)
                    break
            if vname and vid not in vendors:
                vendors[vid] = vname

    if not (version.isascii() and version.isdigit()) or not _DATE_RE.fullmatch(date):
        raise VendorTableError("missing or invalid DocumentInfo Version/ReleaseDate")
    if not vendors:
        raise VendorTableError("no valid manufacturer entries found")
    return vendors, version, date


def render(vendors: dict[int, str], version: str, date: str, tail: str) -> str:
    """Build the full vendors.py text; `tail` is the preserved code after the table."""
    lines = [
        '"""',
        "PROFINET Vendor ID lookup table.",
        "",
        "Maps PROFINET vendor IDs to manufacturer names.",
        "Source: PI (PROFIBUS & PROFINET International) vendor registry.",
        f"Version: {version} ({date})",
        "",
        "Credits:",
        "    Vendor data maintained by PI International",
        "    https://www.profibus.com/products/vendor-id",
        "",
        "Regenerate with tools/update_vendors.py; do not edit the table by hand.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Optional",
        "",
        "profinet_vendor_map = {",
    ]
    for vid in sorted(vendors):
        lines.append(f"    {vid}: {py_str(vendors[vid])},")
    lines.append("}")
    return "\n".join(lines) + "\n" + tail


def load_tail(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    idx = text.find(FUNC_MARKER)
    if idx < 0:
        raise VendorTableError(f"{path}: cannot find get_vendor_name() to preserve")
    return text[idx:]


def read_vendor_map(path: Path) -> dict[int, str]:
    """Extract the current table from an existing vendors.py without importing it."""
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^profinet_vendor_map = (\{.*?^\})", text, re.MULTILINE | re.DOTALL)
    if not m:
        raise VendorTableError(f"{path}: profinet_vendor_map not found")
    table = ast.literal_eval(m.group(1))
    return {int(k): str(v) for k, v in table.items()}


def fetch(url: str) -> bytes:
    if not url.startswith("https://"):
        raise VendorTableError("only https URLs are accepted")
    req = urllib.request.Request(url, headers={"User-Agent": "profinet-py update_vendors"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # nosec B310
        return resp.read(MAX_BYTES + 1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate profinet/vendors.py from the PI table.")
    ap.add_argument("source", nargs="?", help="local Man_ID_Table.xml (default: download)")
    ap.add_argument("--url", default=DEFAULT_URL, help="download URL (https only)")
    ap.add_argument("--output", type=Path, default=VENDORS_PY, help="vendors.py to rewrite")
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 if out of date")
    args = ap.parse_args(argv)

    try:
        data = Path(args.source).read_bytes() if args.source else fetch(args.url)
        vendors, version, date = parse_man_id_table(data)
        old = read_vendor_map(args.output) if args.output.exists() else {}
        new_text = render(vendors, version, date, load_tail(args.output))
    except (VendorTableError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    added = sorted(vendors.keys() - old.keys())
    removed = sorted(old.keys() - vendors.keys())
    renamed = sorted(k for k in vendors.keys() & old.keys() if vendors[k] != old[k])
    print(
        f"registry version {version} ({date}): {len(vendors)} IDs; "
        f"{len(added)} added, {len(removed)} removed, {len(renamed)} renamed"
    )

    current = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
    if args.check:
        return 0 if current == new_text else 1
    if current != new_text:
        args.output.write_text(new_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
