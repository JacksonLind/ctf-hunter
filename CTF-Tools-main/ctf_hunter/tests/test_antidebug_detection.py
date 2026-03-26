"""
tests/test_antidebug_detection.py — Anti-debugging technique detection.

Tests _step10_antidebug_detection directly via mock r2pipe and synthetic
binary data.  No real binary or radare2 installation required.

Groups:
  A (a1–a5):  Signal 1 — import-based detection
  B (b6–b9):  Signal 2 — string-based detection (izj + raw bytes)
  C (c10–c13): Signal 3 — opcode-based detection
  D (d14–d17): Bypass content and severity validation
  E (e18–e20): Edge cases (deduplication, no hits, header-region skip)
"""
from __future__ import annotations

import os
import re
import sys
from unittest.mock import MagicMock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest

from analyzers.disassembly import (
    DisassemblyAnalyzer,
    _step10_antidebug_detection,
    _ANTIDEBUG_IMPORT_DB,
    _ANTIDEBUG_STRING_DB,
    _ANTIDEBUG_INSN_DB,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ANALYZER = DisassemblyAnalyzer()
_DUMMY_PATH = "/tmp/dummy"
_EMPTY_DATA = b"\x7fELF" + b"\x00" * 0x400   # minimal ELF-like header, no opcodes


def _r2(cmdj_map: dict) -> MagicMock:
    mock = MagicMock()
    def _cmdj(cmd):
        return cmdj_map.get(cmd, cmdj_map.get("*", []))
    mock.cmdj.side_effect = _cmdj
    return mock


def _run(r2_mock=None, data=_EMPTY_DATA, imports_raw=None) -> list:
    findings = []
    _step10_antidebug_detection(
        r2_mock,
        _ANALYZER,
        _DUMMY_PATH,
        data,
        imports_raw or [],
        findings,
    )
    return findings


def _titled(findings, substr: str) -> list:
    return [f for f in findings if substr.lower() in f.title.lower()]


# ---------------------------------------------------------------------------
# Shared import fixtures
# ---------------------------------------------------------------------------

def _imp(name: str, plt: int = 0x401010) -> dict:
    return {"name": name, "plt": plt, "vaddr": plt}


# ===========================================================================
# Group A — Signal 1: import-based detection
# ===========================================================================

def test_a1_ptrace_import_detected():
    """ptrace import emits a HIGH anti-debug finding."""
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("ptrace")])
    hits = _titled(findings, "ptrace")
    assert hits, "ptrace import must be flagged"
    assert hits[0].severity == "HIGH"


def test_a2_isdebuggerpresent_detected():
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("IsDebuggerPresent")])
    assert _titled(findings, "IsDebuggerPresent")


def test_a3_ntqueryinformationprocess_detected():
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("NtQueryInformationProcess")])
    assert _titled(findings, "NtQueryInformationProcess")


def test_a4_outputdebugstringa_detected_as_medium():
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("OutputDebugStringA")])
    hits = _titled(findings, "OutputDebugString")
    assert hits
    assert hits[0].severity == "MEDIUM"


def test_a5_call_sites_in_finding_detail():
    """xrefs from the PLT address must appear in the finding location text."""
    r2m = _r2({
        "axtj @ 0x401010": [{"from": 0x401234}, {"from": 0x401256}],
        "izj": [],
    })
    findings = _run(r2m, imports_raw=[_imp("ptrace")])
    detail = findings[0].detail
    assert "0x401234" in detail
    assert "0x401256" in detail


# ===========================================================================
# Group B — Signal 2: string-based detection
# ===========================================================================

def test_b6_proc_self_status_via_izj():
    """/proc/self/status string from izj triggers a HIGH finding."""
    r2m = _r2({
        "izj": [{"string": "/proc/self/status", "vaddr": 0x402000}],
        "*": [],
    })
    findings = _run(r2m)
    hits = _titled(findings, "/proc/self/status")
    assert hits
    assert hits[0].severity == "HIGH"


def test_b7_tracerpid_string_detected():
    r2m = _r2({
        "izj": [{"string": "TracerPid", "vaddr": 0x402010}],
        "*": [],
    })
    findings = _run(r2m)
    assert _titled(findings, "TracerPid")


def test_b8_proc_self_status_via_raw_bytes():
    """/proc/self/status found via raw binary scan when not in izj."""
    data = _EMPTY_DATA + b"/proc/self/status\x00"
    r2m = _r2({"izj": [], "*": []})
    findings = _run(r2m, data=data)
    assert _titled(findings, "/proc/self/status")


def test_b9_benign_string_not_flagged():
    """A random string like 'hello world' must not trigger any finding."""
    r2m = _r2({
        "izj": [{"string": "hello world", "vaddr": 0x402000}],
        "*": [],
    })
    findings = _run(r2m)
    assert not findings


# ===========================================================================
# Group C — Signal 3: opcode-based detection
# ===========================================================================

def test_c10_rdtsc_opcode_detected():
    """RDTSC (0F 31) in binary body triggers a HIGH finding."""
    data = _EMPTY_DATA + bytes([0x0F, 0x31]) + b"\x90" * 8
    findings = _run(data=data)
    hits = _titled(findings, "RDTSC")
    assert hits
    assert hits[0].severity == "HIGH"


def test_c11_cpuid_opcode_detected():
    """CPUID (0F A2) triggers a MEDIUM finding."""
    data = _EMPTY_DATA + bytes([0x0F, 0xA2]) + b"\x90" * 8
    findings = _run(data=data)
    hits = _titled(findings, "CPUID")
    assert hits
    assert hits[0].severity == "MEDIUM"


def test_c12_int3_self_trap_detected():
    """INT3 (CC) in binary body triggers detection."""
    data = _EMPTY_DATA + bytes([0xCC]) + b"\x90" * 8
    findings = _run(data=data)
    assert _titled(findings, "INT3")


def test_c13_rdtsc_in_elf_header_skipped():
    """0F 31 appearing within the first 0x200 bytes (ELF header region)
    must not trigger a finding — the scan skips that region."""
    # Place RDTSC inside the ELF header bytes (offset 0x10)
    data = bytearray(b"\x7fELF" + b"\x00" * 0x200)
    data[0x10] = 0x0F
    data[0x11] = 0x31
    # Ensure there is NO second occurrence beyond 0x200
    findings = _run(data=bytes(data))
    assert not _titled(findings, "RDTSC"), (
        "RDTSC opcode inside the first 0x200 bytes must be ignored"
    )


# ===========================================================================
# Group D — Bypass content and severity
# ===========================================================================

def test_d14_bypass_instructions_present_for_ptrace():
    """ptrace finding detail must contain GDB bypass commands."""
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("ptrace")])
    detail = findings[0].detail
    assert "catch syscall ptrace" in detail
    assert "set $rax = 0" in detail


def test_d15_bypass_instructions_present_for_rdtsc():
    """RDTSC finding must mention scheduler-locking and NOP patch."""
    data = _EMPTY_DATA + bytes([0x0F, 0x31])
    findings = _run(data=data)
    detail = _titled(findings, "RDTSC")[0].detail
    assert "scheduler-locking" in detail
    assert "NOP" in detail


def test_d16_proc_self_status_bypass_mentions_ldpreload():
    """/proc/self/status finding must suggest an LD_PRELOAD shim."""
    data = _EMPTY_DATA + b"/proc/self/status\x00"
    findings = _run(data=data)
    detail = _titled(findings, "/proc/self/status")[0].detail
    assert "LD_PRELOAD" in detail


def test_d17_finding_confidence_high():
    """All anti-debug findings should have confidence >= 0.80."""
    r2m = _r2({"axtj @ 0x401010": [], "izj": []})
    findings = _run(r2m, imports_raw=[_imp("IsDebuggerPresent")])
    assert all(f.confidence >= 0.80 for f in findings)


# ===========================================================================
# Group E — Edge cases
# ===========================================================================

def test_e18_same_technique_not_emitted_twice():
    """If ptrace appears in both imports and string table it is only reported once."""
    r2m = _r2({
        "axtj @ 0x401010": [],
        # This would be weird but let's make sure dedup works
        "izj": [],
        "*": [],
    })
    findings = _run(
        r2m,
        imports_raw=[_imp("ptrace"), _imp("ptrace", plt=0x401020)],
    )
    ptrace_hits = _titled(findings, "ptrace anti-debug")
    assert len(ptrace_hits) == 1, "duplicate technique must be deduplicated"


def test_e19_no_antidebug_produces_no_findings():
    """A completely clean binary with no indicators should produce no findings."""
    r2m = _r2({"izj": [], "*": []})
    findings = _run(r2m, data=_EMPTY_DATA, imports_raw=[_imp("printf")])
    assert not findings


def test_e20_r2_none_falls_back_to_raw_scan():
    """When r2=None (capstone fallback path) raw byte scan still works."""
    data = _EMPTY_DATA + bytes([0x0F, 0x31])
    findings = _run(r2_mock=None, data=data, imports_raw=[])
    assert _titled(findings, "RDTSC"), "RDTSC must be detected without r2pipe"
