"""
tests/test_packer_detection.py — Packer/protector detection in BinaryAnalyzer.

Tests _check_packer_indicators directly using synthetic section data and
raw binary blobs.  No real PE/ELF binary required.

Groups:
  A (a1–a5):  Signal 1 — known packer section names
  B (b6–b10): Signal 2 — high-entropy sections
  C (c11–c14): Signal 3 — sparse PE import table (PE format)
  D (d15–d17): Signal 4 — known packer byte signatures
  E (e18–e20): Edge cases (clean binary, confidence scaling, OEP guidance)
"""
from __future__ import annotations

import math
import os
import random
import struct
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest

from analyzers.binary import BinaryAnalyzer, _shannon_entropy, _PACKER_BYTE_SIGS

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ANA = BinaryAnalyzer()
_DUMMY_PATH = "/tmp/dummy_packer"


# Minimal _SectionInfo-compatible NamedTuple — mirrors binary.py's _SectionInfo
from typing import NamedTuple


class _Sec(NamedTuple):
    name: str
    vaddr: int
    size: int
    data: bytes
    flags: int = 0


def _run(fmt: str, data: bytes, sections: list) -> list:
    return _ANA._check_packer_indicators(_DUMMY_PATH, fmt, data, sections)


def _titled(findings, substr: str) -> list:
    return [f for f in findings if substr.lower() in f.title.lower()]


def _high_entropy_bytes(n: int, seed: int = 42) -> bytes:
    """Return *n* pseudo-random bytes with entropy > 7.0 bits/byte."""
    rng = random.Random(seed)
    return bytes(rng.randint(0, 255) for _ in range(n))


def _low_entropy_bytes(n: int) -> bytes:
    """Return *n* bytes with low entropy (repeating ASCII string)."""
    pattern = b"hello world this is low entropy text "
    return (pattern * (n // len(pattern) + 1))[:n]


# ===========================================================================
# Group A — Signal 1: Known packer section names
# ===========================================================================

def test_a1_upx0_section_detected():
    """A section named 'UPX0' must trigger a packer finding."""
    sec = _Sec("UPX0", 0x1000, 0x200, _high_entropy_bytes(0x200))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings, "UPX0 section must trigger packer detection"
    assert "packer" in findings[0].title.lower()


def test_a2_upx1_section_detected():
    sec = _Sec("UPX1", 0x2000, 0x200, _high_entropy_bytes(0x200, seed=1))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings


def test_a3_vmp0_section_detected():
    """VMProtect's .vmp0 section must be flagged."""
    sec = _Sec(".vmp0", 0x1000, 0x200, _high_entropy_bytes(0x200, seed=2))
    findings = _run("PE", b"MZ" + b"\x00" * 0x100, [sec])
    assert findings
    assert "vmp" in findings[0].detail.lower() or "vmprotect" in findings[0].detail.lower()


def test_a4_mpress1_section_detected():
    sec = _Sec(".MPRESS1", 0x1000, 0x200, _high_entropy_bytes(0x200, seed=3))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings


def test_a5_normal_text_section_not_flagged_by_name():
    """.text is not a packer section name and must not trigger a name-based finding."""
    sec = _Sec(".text", 0x1000, 0x200, _low_entropy_bytes(0x200))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    # .text with low entropy should produce no findings at all
    assert not findings


# ===========================================================================
# Group B — Signal 2: High-entropy sections
# ===========================================================================

def test_b6_high_entropy_text_section_flagged():
    """.text with entropy > 7.0 must be detected as possibly packed."""
    data = _high_entropy_bytes(1024)
    assert _shannon_entropy(data) >= 7.0, "test data must have high entropy"
    sec = _Sec(".text", 0x1000, len(data), data)
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings


def test_b7_low_entropy_section_not_flagged():
    """Sections with entropy < 7.0 must not generate a packer finding."""
    data = _low_entropy_bytes(1024)
    assert _shannon_entropy(data) < 7.0
    sec = _Sec(".text", 0x1000, len(data), data)
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert not findings


def test_b8_rodata_skipped_even_if_high_entropy():
    """.rodata is excluded from entropy scan to avoid false positives."""
    data = _high_entropy_bytes(1024, seed=10)
    sec = _Sec(".rodata", 0x2000, len(data), data)
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    # Only name-based check runs for .rodata — which won't match any packer name
    assert not findings


def test_b9_tiny_section_under_512_skipped():
    """Sections smaller than 512 bytes are skipped for entropy scan."""
    data = _high_entropy_bytes(256, seed=11)   # < 512 bytes
    assert _shannon_entropy(data) >= 7.0
    sec = _Sec(".text", 0x1000, len(data), data)
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert not findings


def test_b10_entropy_value_appears_in_detail():
    """The entropy value must appear in the finding detail text."""
    data = _high_entropy_bytes(1024, seed=12)
    sec = _Sec(".data", 0x3000, len(data), data)
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings
    # Entropy value like "7.XX" should appear in the detail
    import re
    assert re.search(r'7\.\d+', findings[0].detail), "entropy value must appear in detail"


# ===========================================================================
# Group C — Signal 3: Sparse PE import table
# ===========================================================================
# Note: building a valid synthetic PE to test the import-table parser is complex;
# we test the function gracefully ignores malformed PE data and focus on the
# section-name and byte-signature signals as the authoritative packer tests.

def test_c11_pe_fmt_with_upx_section_gives_finding():
    """PE format + UPX section name combo still produces a finding."""
    sec = _Sec("UPX0", 0x1000, 0x200, _high_entropy_bytes(0x200, seed=13))
    findings = _run("PE", b"MZ" + b"\x00" * 0x100, [sec])
    assert findings


def test_c12_pe_no_sections_no_finding():
    """A PE with no suspicious sections and no byte sigs produces no finding."""
    findings = _run("PE", b"MZ" + b"\x00" * 0x100, [])
    assert not findings


def test_c13_elf_format_no_pe_import_check():
    """ELF format skips the PE import check — no crash, no false finding."""
    sec = _Sec(".text", 0x1000, 1024, _low_entropy_bytes(1024))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x200, [sec])
    assert not findings


def test_c14_malformed_pe_import_table_does_not_crash():
    """Malformed PE data in the import-table region must be caught silently."""
    # Craft just enough of a PE header to pass the format check without valid data
    data = b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"\x00" * 0x100
    sec = _Sec(".text", 0x1000, 512, _low_entropy_bytes(512))
    try:
        findings = _run("PE", data, [sec])
    except Exception as exc:
        pytest.fail(f"_check_packer_indicators raised: {exc}")


# ===========================================================================
# Group D — Signal 4: Known packer byte signatures
# ===========================================================================

def test_d15_mpress_sig_detected():
    """MPRESS pushad+call signature triggers a finding."""
    mpress_sig = bytes([0x60, 0xe8, 0x00, 0x00, 0x00, 0x00])
    # Place the sig at offset 0x300 (beyond the 0x200 header skip)
    padding = b"\x00" * 0x300
    data = padding + mpress_sig + b"\x00" * 0x200
    findings = _run("ELF", data, [])
    assert findings, "MPRESS signature must be detected"
    assert "mpress" in findings[0].detail.lower()


def test_d16_aspack_sig_detected():
    """ASPack pushad+call+3 signature triggers a finding."""
    aspack_sig = bytes([0x60, 0xe8, 0x03, 0x00, 0x00, 0x00])
    data = b"\x00" * 0x300 + aspack_sig + b"\x00" * 0x200
    findings = _run("ELF", data, [])
    assert findings
    assert "aspack" in findings[0].detail.lower()


def test_d17_sig_in_header_region_not_detected():
    """Byte signatures in the first 0x200 bytes (header region) are skipped."""
    mpress_sig = bytes([0x60, 0xe8, 0x00, 0x00, 0x00, 0x00])
    # Place sig at offset 0x100 — inside the header region
    data = b"\x00" * 0x100 + mpress_sig + b"\x00" * 0x400
    findings = _run("ELF", data, [])
    assert not findings, "sig inside header region (< 0x200) must be ignored"


# ===========================================================================
# Group E — Edge cases
# ===========================================================================

def test_e18_clean_binary_no_findings():
    """A completely clean binary with low-entropy .text and no sigs produces nothing."""
    sec = _Sec(".text", 0x1000, 2048, _low_entropy_bytes(2048))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x400, [sec])
    assert not findings


def test_e19_confidence_scales_with_indicator_count():
    """More indicators → higher confidence (capped at 0.95)."""
    # Two indicators: UPX0 name + high entropy section
    sec1 = _Sec("UPX0", 0x1000, 1024, _high_entropy_bytes(1024, seed=20))
    sec2 = _Sec(".text", 0x2000, 1024, _high_entropy_bytes(1024, seed=21))
    findings_two = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec1, sec2])

    # One indicator only: just the name, low entropy data
    sec_single = _Sec("UPX0", 0x1000, 1024, _low_entropy_bytes(1024))
    findings_one = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec_single])

    assert findings_two and findings_one
    assert findings_two[0].confidence >= findings_one[0].confidence


def test_e20_oep_guidance_in_detail():
    """Finding detail must mention OEP (original entry point) guidance."""
    sec = _Sec("UPX0", 0x1000, 0x200, _high_entropy_bytes(0x200, seed=30))
    findings = _run("ELF", b"\x7fELF" + b"\x00" * 0x100, [sec])
    assert findings
    detail = findings[0].detail.lower()
    assert "oep" in detail or "original entry point" in detail
