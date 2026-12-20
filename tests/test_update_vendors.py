"""Tests for tools/update_vendors.py (no network)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "update_vendors", Path(__file__).resolve().parent.parent / "tools" / "update_vendors.py"
)
assert _SPEC and _SPEC.loader
uv = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(uv)

NS = (
    'xmlns="http://www.profibus.com/IM/2003/11/Man_ID" xmlns:doc="http://www.profibus.com/Document"'
)


def _doc(body: str, version: str = "481", date: str = "2026-11-26") -> bytes:
    return (
        f'<?xml version="1.0"?><Man_ID_Table {NS}>'
        f'<doc:DocumentInfo Version="{version}" ReleaseDate="{date}"/>{body}</Man_ID_Table>'
    ).encode()


def _man(vid: str, name: str) -> str:
    return (
        f'<Manufacturer ID="{vid}"><ManufacturerInfo>'
        f"<ManufacturerName>{name}</ManufacturerName></ManufacturerInfo></Manufacturer>"
    )


def test_parse_valid_and_normalise():
    body = (
        "<!--<Manufacturer ID='9'><ManufacturerName>Hidden</ManufacturerName></Manufacturer>-->"
        + _man("2", "  Rockwell\n  Automation ")
        + _man("1", "Acromag &amp; Co")
        + _man("65535", "IO-LINK Community")
    )
    vendors, version, date = uv.parse_man_id_table(_doc(body))
    assert vendors == {1: "Acromag & Co", 2: "Rockwell Automation", 65535: "IO-LINK Community"}
    assert (version, date) == ("481", "2026-11-26")


def test_invalid_entries_skipped_first_duplicate_wins():
    body = (
        _man("-1", "neg")
        + _man("65536", "too big")
        + _man("abc", "text")
        + _man("0x10", "hex")
        + _man("7", "   ")
        + _man("5", "ABB")
        + _man("5", "Other")
        + _man("6", "A&#x85;B")
    )
    vendors, _, _ = uv.parse_man_id_table(_doc(body))
    assert vendors == {5: "ABB", 6: "A B"}


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"<not xml",
        b'<!DOCTYPE x [<!ENTITY a "b">]><x/>',
        _doc(_man("1", "A"), version="x"),
        _doc(_man("1", "A"), date="26-11-2026"),
        _doc(_man("-5", "A")),
        b"<Man_ID_Table/>",
    ],
)
def test_malformed_rejected(data):
    with pytest.raises(uv.VendorTableError):
        uv.parse_man_id_table(data)


def test_oversized_rejected():
    with pytest.raises(uv.VendorTableError):
        uv.parse_man_id_table(b"x" * (uv.MAX_BYTES + 1))


def test_render_is_sorted_and_keeps_tail():
    tail = "\n\ndef get_vendor_name(vendor_id):\n    return 1\n"
    text = uv.render({2: 'Q"uote', 1: "Ü"}, "9", "2030-01-01", tail)
    assert text.index("    1:") < text.index("    2:")
    assert "Version: 9 (2030-01-01)" in text
    assert text.endswith(tail)
    ns: dict = {}
    exec(compile(text, "v", "exec"), ns)  # noqa: S102  # nosec B102
    assert ns["profinet_vendor_map"] == {1: "Ü", 2: 'Q"uote'}


def test_current_vendors_py_is_parseable():
    assert uv.read_vendor_map(uv.VENDORS_PY)
    assert uv.load_tail(uv.VENDORS_PY).startswith("\n\ndef get_vendor_name(")


@pytest.mark.parametrize(
    ("value", "literal"),
    [("ABB", '"ABB"'), ('R"G', "'R\"G'"), ("it's", '"it\'s"'), ("a\\b", '"a\\\\b"')],
)
def test_py_str_matches_ruff_quoting(value, literal):
    assert uv.py_str(value) == literal
    assert eval(literal) == value  # noqa: S307  # nosec B307
