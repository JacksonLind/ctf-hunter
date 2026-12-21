"""
tests/test_validation_fingerprint.py — Validation routine fingerprinting.

Tests _step9_validation_fingerprint directly using a mock r2pipe object so
no real binary or radare2 installation is needed.

Groups:
  A (a1–a5):  Signal 1 — comparison import caller detection
  B (b6–b9):  Signal 2 — win/lose string proximity
  C (c10–c14): Signal 3 — cmp-immediate loop detection
  D (d15–d18): Combined scoring and output content
  E (e19–e20): Edge cases (no candidates, fast-mode caller limit)
"""
from __future__ import annotations

import re
import sys
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest

from analyzers.disassembly import (
    DisassemblyAnalyzer,
    _step9_validation_fingerprint,
    _WIN_LOSE_STRINGS,
    _CMP_FUNC_NAMES,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FLAG_RE = re.compile(r"flag\{[^}]+\}", re.IGNORECASE)
_ANALYZER = DisassemblyAnalyzer()
_DUMMY_PATH = "/tmp/dummy_binary"


def _r2(cmdj_map: dict) -> MagicMock:
    """Build a mock r2 object whose cmdj() dispatches via cmdj_map.

    Keys are exact command strings.  Use "*" as a catch-all that returns [].
    """
    mock = MagicMock()

    def _cmdj(cmd: str):
        if cmd in cmdj_map:
            return cmdj_map[cmd]
        # Wildcard catch-all
        if "*" in cmdj_map:
            return cmdj_map["*"]
        return []

    mock.cmdj.side_effect = _cmdj
    return mock


def _run(r2_mock, funcs=None, imports_raw=None, depth="deep") -> list:
    findings = []
    _step9_validation_fingerprint(
        r2_mock,
        _ANALYZER,
        _DUMMY_PATH,
        depth,
        funcs or [],
        imports_raw or [],
        findings,
    )
    return findings


def _titles(findings) -> list[str]:
    return [f.title for f in findings]


def _summary(findings):
    return next((f for f in findings if "fingerprint" in f.title.lower()), None)


def _detail(findings):
    return next((f for f in findings if "top validation" in f.title.lower()), None)


# ---------------------------------------------------------------------------
# Fixtures — reusable mock data
# ---------------------------------------------------------------------------

# A function at 0x401100 named "check_flag" that calls strcmp at 0x401150
_STRCMP_IMPORT = {"name": "strcmp@plt", "plt": 0x401020, "vaddr": 0x401020}
_STRCMP_XREF   = [{"from": 0x401150}]   # call site inside check_flag
_CHECK_FLAG_FI = [{"offset": 0x401100, "name": "check_flag", "nbbs": 6}]

# A function at 0x401200 named "print_result" referencing "Correct!"
_CORRECT_STR   = {"string": "Correct!", "vaddr": 0x402000}
_CORRECT_XREF  = [{"from": 0x401250}]
_PRINT_RESULT_FI = [{"offset": 0x401200, "name": "print_result", "nbbs": 3}]

# pdfj with cmp immediates for check_flag
_PDF_CMP_OPS = {
    "ops": [
        {"disasm": "cmp rax, 0x66"},   # 'f'
        {"disasm": "cmp rax, 0x6c"},   # 'l'
        {"disasm": "cmp rax, 0x61"},   # 'a'
        {"disasm": "cmp rax, 0x67"},   # 'g'
        {"disasm": "je 0x4011a0"},
    ]
}


# ===========================================================================
# Group A — Signal 1: comparison import callers
# ===========================================================================

def test_a1_strcmp_caller_detected():
    """Function that calls strcmp gets +3 score and appears in candidates."""
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,
        "afij @ 0x401150": _CHECK_FLAG_FI,
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    assert _summary(findings), "should emit a summary finding"
    assert "check_flag" in _summary(findings).detail


def test_a2_memcmp_caller_detected():
    """memcmp callers also trigger Signal 1."""
    memcmp_imp = {"name": "memcmp@plt", "plt": 0x401030, "vaddr": 0x401030}
    r2m = _r2({
        "axtj @ 0x401030": [{"from": 0x401160}],
        "afij @ 0x401160": [{"offset": 0x401100, "name": "verify_buf", "nbbs": 4}],
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[memcmp_imp])
    assert _summary(findings)
    assert "verify_buf" in _summary(findings).detail


def test_a3_strncmp_caller_detected():
    """strncmp (with @plt suffix) is recognised and callers are flagged."""
    imp = {"name": "strncmp@plt", "plt": 0x401040, "vaddr": 0x401040}
    r2m = _r2({
        "axtj @ 0x401040": [{"from": 0x401180}],
        "afij @ 0x401180": [{"offset": 0x401120, "name": "cmp_input", "nbbs": 5}],
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[imp])
    assert _summary(findings)
    assert "cmp_input" in _summary(findings).detail


def test_a4_non_cmp_import_ignored():
    """printf import should not trigger Signal 1."""
    printf_imp = {"name": "printf@plt", "plt": 0x401010, "vaddr": 0x401010}
    r2m = _r2({"izj": [], "*": []})
    findings = _run(r2m, imports_raw=[printf_imp])
    assert not findings, "printf should not be flagged as a comparison import"


def test_a5_call_site_appears_in_gdb_hints():
    """The GDB breakpoint command must include the call site address."""
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,
        "afij @ 0x401150": _CHECK_FLAG_FI,
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    det = _detail(findings)
    assert det, "top validation detail finding expected"
    assert "0x401150" in det.detail


# ===========================================================================
# Group B — Signal 2: win/lose string proximity
# ===========================================================================

def test_b6_correct_string_flags_caller():
    """Function referencing 'Correct!' gets +3 from Signal 2."""
    r2m = _r2({
        "axtj @ 0x402000": _CORRECT_XREF,
        "afij @ 0x401250": _PRINT_RESULT_FI,
        "izj": [_CORRECT_STR],
        "*": [],
    })
    findings = _run(r2m)
    assert _summary(findings)
    assert "print_result" in _summary(findings).detail


def test_b7_flag_prefix_string_gets_highest_weight():
    """String 'flag{' has weight 4 — highest in the table."""
    assert _WIN_LOSE_STRINGS["flag{"] == 4
    flag_str = {"string": "flag{example}", "vaddr": 0x402010}
    r2m = _r2({
        "axtj @ 0x402010": [{"from": 0x401300}],
        "afij @ 0x401300": [{"offset": 0x401300, "name": "output_flag", "nbbs": 2}],
        "izj": [flag_str],
        "*": [],
    })
    findings = _run(r2m)
    det = _detail(findings)
    assert det
    assert "output_flag" in det.detail


def test_b8_wrong_string_detected():
    """'Wrong' string (weight 3) triggers Signal 2."""
    wrong_str = {"string": "Wrong password!", "vaddr": 0x402020}
    r2m = _r2({
        "axtj @ 0x402020": [{"from": 0x401350}],
        "afij @ 0x401350": [{"offset": 0x401350, "name": "handle_fail", "nbbs": 2}],
        "izj": [wrong_str],
        "*": [],
    })
    findings = _run(r2m)
    assert _summary(findings)
    assert "handle_fail" in _summary(findings).detail


def test_b9_irrelevant_string_not_flagged():
    """A generic string like 'Enter your name:' should not trigger Signal 2."""
    boring_str = {"string": "Enter your name:", "vaddr": 0x402030}
    r2m = _r2({
        "izj": [boring_str],
        "*": [],
    })
    findings = _run(r2m)
    assert not findings


# ===========================================================================
# Group C — Signal 3: cmp-immediate loop detection
# ===========================================================================

def test_c10_cmp_immediates_extracted():
    """ASCII cmp immediates produce a comparison target character string."""
    funcs = [{"offset": 0x401100, "name": "check_flag", "nbbs": 6}]
    r2m = _r2({
        "izj": [],
        f"pdfj @ 0x401100": _PDF_CMP_OPS,
        "*": [],
    })
    findings = _run(r2m, funcs=funcs)
    det = _detail(findings)
    assert det, "detail finding expected"
    # 'f', 'l', 'a', 'g' should all appear in the comparison targets line
    assert "flag" in det.detail.lower() or all(
        c in det.detail for c in ["0x66", "0x6c", "0x61", "0x67"]
    )


def test_c11_single_cmp_imm_not_flagged():
    """A single cmp immediate (< 2) must NOT trigger Signal 3 (too noisy)."""
    funcs = [{"offset": 0x401100, "name": "lone_cmp", "nbbs": 2}]
    pdf = {"ops": [{"disasm": "cmp rax, 0x41"}]}
    r2m = _r2({
        "izj": [],
        "pdfj @ 0x401100": pdf,
        "*": [],
    })
    findings = _run(r2m, funcs=funcs)
    # lone_cmp should not appear at all (no other signals)
    assert not any("lone_cmp" in (f.detail or "") for f in findings)


def test_c12_non_ascii_cmp_immediates_ignored():
    """cmp immediates outside 0x20–0x7e should not appear in cmp_targets."""
    funcs = [{"offset": 0x401100, "name": "check_fn", "nbbs": 4}]
    pdf = {
        "ops": [
            {"disasm": "cmp rax, 0x01"},   # control char — ignore
            {"disasm": "cmp rax, 0xff"},   # high byte — ignore
            {"disasm": "cmp rax, 0x41"},   # 'A' — keep
            {"disasm": "cmp rax, 0x42"},   # 'B' — keep
        ]
    }
    r2m = _r2({
        "izj": [],
        "pdfj @ 0x401100": pdf,
        "*": [],
    })
    findings = _run(r2m, funcs=funcs)
    det = _detail(findings)
    assert det
    # 0x01 and 0xff must NOT appear
    assert "0x1" not in det.detail
    assert "0xff" not in det.detail
    # 0x41 and 0x42 must appear
    assert "0x41" in det.detail
    assert "0x42" in det.detail


def test_c13_score_capped_at_3_for_many_imms():
    """Signal 3 bonus is capped at +3 regardless of number of cmp immediates."""
    ops = [{"disasm": f"cmp rax, {0x41 + i}"} for i in range(30)]
    funcs = [{"offset": 0x401100, "name": "big_cmp", "nbbs": 10}]
    r2m = _r2({
        "izj": [],
        "pdfj @ 0x401100": {"ops": ops},
        "*": [],
    })
    findings = _run(r2m, funcs=funcs)
    # Score should be capped: min(30 * 0.4, 3.0) = 3.0
    assert _summary(findings)
    assert "score=3.0" in _summary(findings).detail


def test_c14_pdfj_error_does_not_crash():
    """If pdfj raises an exception for a function, the step must not crash."""
    funcs = [{"offset": 0x401100, "name": "bad_fn", "nbbs": 4}]
    mock = MagicMock()
    mock.cmdj.side_effect = lambda cmd: (_ for _ in ()).throw(RuntimeError("r2 crashed")) \
        if "pdfj" in cmd else []
    findings = _run(mock, funcs=funcs)
    # No crash — empty findings is fine
    assert isinstance(findings, list)


# ===========================================================================
# Group D — Combined scoring and output content
# ===========================================================================

def test_d15_combined_signals_produce_higher_score():
    """Function with BOTH strcmp call AND 'Correct!' string scores higher than either alone."""
    # Signal 1: strcmp caller → +3
    # Signal 2: 'Correct!' → +3
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,       # strcmp call site
        "afij @ 0x401150": _CHECK_FLAG_FI,      # maps to check_flag @ 0x401100
        "axtj @ 0x402000": [{"from": 0x401160}],  # 'Correct!' ref in same function
        "afij @ 0x401160": _CHECK_FLAG_FI,
        "izj": [_CORRECT_STR],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    assert _summary(findings)
    # Combined score should be 6.0
    assert "score=6.0" in _summary(findings).detail


def test_d16_top_candidate_finding_severity_is_high():
    """Top validation candidate finding must be HIGH severity."""
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,
        "afij @ 0x401150": _CHECK_FLAG_FI,
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    det = _detail(findings)
    assert det
    assert det.severity == "HIGH"


def test_d17_pwntools_template_in_detail():
    """The detail finding must include a pwntools process() template."""
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,
        "afij @ 0x401150": _CHECK_FLAG_FI,
        "izj": [],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    det = _detail(findings)
    assert det
    assert "from pwn import" in det.detail
    assert "process" in det.detail


def test_d18_summary_lists_multiple_candidates():
    """When two separate functions are flagged both appear in the summary."""
    # Function A: calls strcmp
    # Function B: references "Wrong"
    wrong_str = {"string": "Wrong!", "vaddr": 0x402040}
    r2m = _r2({
        "axtj @ 0x401020": _STRCMP_XREF,
        "afij @ 0x401150": _CHECK_FLAG_FI,          # fn A: check_flag @ 0x401100
        "axtj @ 0x402040": [{"from": 0x401280}],
        "afij @ 0x401280": [{"offset": 0x401280, "name": "fail_handler", "nbbs": 2}],
        "izj": [wrong_str],
        "*": [],
    })
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT])
    assert _summary(findings)
    assert "check_flag" in _summary(findings).detail
    assert "fail_handler" in _summary(findings).detail


# ===========================================================================
# Group E — Edge cases
# ===========================================================================

def test_e19_no_signals_produces_no_findings():
    """If none of the three signals fire, no findings are emitted."""
    r2m = _r2({
        "izj": [{"string": "Hello, world!", "vaddr": 0x402000}],
        "*": [],
    })
    findings = _run(r2m)
    assert not findings


def test_e20_fast_mode_limits_callers():
    """In fast mode the per-import caller limit is 8, not 20."""
    # Provide 15 xrefs — only 8 should be processed
    xrefs = [{"from": 0x401100 + i * 0x10} for i in range(15)]
    fi_responses = {
        f"afij @ 0x{0x401100 + i * 0x10:x}": [
            {"offset": 0x401100 + i * 0x10, "name": f"fn_{i}", "nbbs": 2}
        ]
        for i in range(15)
    }
    cmdj_map: dict = {
        "axtj @ 0x401020": xrefs,
        "izj": [],
        "*": [],
    }
    cmdj_map.update(fi_responses)

    r2m = _r2(cmdj_map)
    findings = _run(r2m, imports_raw=[_STRCMP_IMPORT], depth="fast")

    # Count distinct function names in summary
    summ = _summary(findings)
    assert summ
    # In fast mode at most 8 callers processed — summary lists up to 5
    # so we verify it doesn't list fn_8 through fn_14
    for i in range(8, 15):
        assert f"fn_{i}" not in summ.detail
