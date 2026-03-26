"""
tests/test_xor_loop_decrypt.py — XOR decryption-loop detection.

Tests _step11_xor_loop_decrypt directly via mock r2pipe.
No real binary or radare2 installation required.

Groups:
  A (a1–a5):  Basic loop detection (xor + backward branch)
  B (b6–b10): Key extraction (single-byte, multi-byte, blacklisted)
  C (c11–c14): Buffer reading and decryption output
  D (d15–d17): flag_match and confidence values
  E (e18–e20): Edge cases (dedup, fast limit, no loops)
"""
from __future__ import annotations

import os
import sys
from unittest.mock import MagicMock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest

from analyzers.disassembly import (
    DisassemblyAnalyzer,
    _step11_xor_loop_decrypt,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ANALYZER = DisassemblyAnalyzer()
_DUMMY_PATH = "/tmp/dummy_xor"


def _op(disasm: str, offset: int = 0x401000, jump: int = 0) -> dict:
    d = {"disasm": disasm, "offset": offset}
    if jump:
        d["jump"] = jump
    return d


def _pdf(ops: list, addr: int = 0x401000) -> dict:
    return {"offset": addr, "ops": ops}


def _func(addr: int = 0x401000, name: str = "sub_0x401000") -> dict:
    return {"offset": addr, "name": name}


def _r2(pdfj_map: dict, p8_map: dict | None = None) -> MagicMock:
    """Build a mock r2 object.

    pdfj_map: {addr_hex_str -> pdf_dict}  e.g. {"0x401000": _pdf(...)}
    p8_map:   {cmd_str -> hex_str}  e.g. {"p8 16 @ 0x402000": "41424344..."}
    """
    mock = MagicMock()
    p8_map = p8_map or {}

    def _cmdj(cmd: str):
        for key, val in pdfj_map.items():
            if key in cmd:
                return val
        return None

    def _cmd(cmd: str) -> str:
        for key, val in p8_map.items():
            if cmd.strip() == key.strip():
                return val
        return ""

    mock.cmdj.side_effect = _cmdj
    mock.cmd.side_effect = _cmd
    return mock


def _run(r2_mock, funcs: list, depth: str = "deep") -> list:
    findings = []
    _step11_xor_loop_decrypt(r2_mock, _ANALYZER, _DUMMY_PATH, depth, funcs, findings)
    return findings


def _titled(findings, substr: str) -> list:
    return [f for f in findings if substr.lower() in f.title.lower()]


# ---------------------------------------------------------------------------
# Minimal XOR-loop op sequence factory
# ---------------------------------------------------------------------------

def _basic_xor_loop(
    fn_addr: int = 0x401000,
    key: int = 0x42,
    buf_va: int = 0,
) -> list:
    """Return a minimal pdfj ops list: lea (optional), xor imm, jnz backward."""
    ops = []
    off = fn_addr
    if buf_va:
        ops.append(_op(f"lea rdi, [0x{buf_va:x}]", offset=off))
        off += 3
    ops.append(_op(f"xor byte [rdi], 0x{key:02x}", offset=off))
    xor_off = off
    off += 2
    ops.append(_op("inc rdi", offset=off))
    off += 1
    # backward branch: jump target ≤ xor_off
    ops.append(_op(f"jnz 0x{xor_off:x}", offset=off, jump=xor_off))
    return ops


# ===========================================================================
# Group A — Basic loop detection
# ===========================================================================

def test_a1_xor_loop_detected():
    """A simple xor-imm + jnz-backward sequence produces a finding."""
    ops = _basic_xor_loop(key=0x42)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert findings, "XOR loop must be detected"


def test_a2_finding_title_contains_key():
    """Finding title must mention the XOR key."""
    ops = _basic_xor_loop(key=0x37)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert findings
    assert "0x37" in findings[0].title


def test_a3_finding_severity_is_high():
    ops = _basic_xor_loop(key=0x13)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert findings[0].severity == "HIGH"


def test_a4_no_backward_branch_no_finding():
    """xor + forward jnz (target > xor addr) must NOT be flagged."""
    ops = [
        _op("xor byte [rdi], 0x42", offset=0x401000),
        # forward jump: target 0x401010 > 0x401000
        _op("jnz 0x401010", offset=0x401002, jump=0x401010),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert not findings


def test_a5_jne_also_detected_as_loop_branch():
    """jne is an alias for jnz and should confirm the loop."""
    ops = [
        _op("xor byte [rdi], 0x55", offset=0x401000),
        _op("inc rdi", offset=0x401002),
        _op("jne 0x401000", offset=0x401003, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert findings


# ===========================================================================
# Group B — Key extraction
# ===========================================================================

def test_b6_single_byte_key_in_detail():
    ops = _basic_xor_loop(key=0x5a)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert "0x5a" in findings[0].detail


def test_b7_key_0x00_blacklisted():
    """key=0x00 is a no-op XOR and must not produce a finding."""
    ops = [
        _op("xor byte [rdi], 0x0", offset=0x401000),
        _op("jnz 0x401000", offset=0x401002, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert not findings


def test_b8_key_0xff_blacklisted():
    """key=0xff (bit-flip) is too common to be a real encryption key."""
    ops = [
        _op("xor byte [rdi], 0xff", offset=0x401000),
        _op("jnz 0x401000", offset=0x401002, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert not findings


def test_b9_multi_byte_key_collected():
    """Two distinct xor immediates in the same loop window → multi-byte key."""
    ops = [
        _op("xor byte [rdi], 0x11", offset=0x401000),
        _op("inc rdi", offset=0x401002),
        _op("xor byte [rdi], 0x22", offset=0x401003),
        _op("inc rdi", offset=0x401005),
        _op("jnz 0x401000", offset=0x401006, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert findings
    # Both key bytes should appear in the detail
    detail = findings[0].detail
    assert "0x11" in detail
    assert "0x22" in detail


def test_b10_key_0x20_blacklisted():
    """0x20 (space) is blacklisted as a trivial key."""
    ops = [
        _op("xor byte [rdi], 0x20", offset=0x401000),
        _op("jnz 0x401000", offset=0x401002, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert not findings


# ===========================================================================
# Group C — Buffer reading and decryption output
# ===========================================================================

def test_c11_buf_va_appears_in_detail():
    """When a lea instruction is found the buffer VA appears in the detail."""
    buf_va = 0x402000
    ops = _basic_xor_loop(key=0x42, buf_va=buf_va)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert f"0x{buf_va:08x}" in findings[0].detail


def test_c12_decrypted_string_in_detail():
    """When p8 returns bytes that decrypt to printable text it appears in detail."""
    buf_va = 0x402000
    key = 0x42
    plaintext = b"hello_ctf_world!"     # 16 printable bytes
    encrypted = bytes(b ^ key for b in plaintext)
    hex_str = encrypted.hex()

    ops = _basic_xor_loop(key=key, buf_va=buf_va)
    p8_cmd = f"p8 256 @ 0x{buf_va:x}"
    # Pad to 256 bytes with XOR'd nulls (null ^ key = key, so we use 0x00 XOR key)
    padded = encrypted + bytes([key]) + bytes(256 - len(encrypted) - 1)
    r2m = _r2({"0x401000": _pdf(ops)}, {p8_cmd: padded.hex()})
    findings = _run(r2m, [_func()])
    assert findings
    assert "hello_ctf_world" in findings[0].detail


def test_c13_short_decrypted_string_not_shown():
    """Decrypted output shorter than _XOR_MIN_PRINTABLE (6) must not appear."""
    buf_va = 0x402000
    key = 0x42
    plaintext = b"ab"    # only 2 bytes — below minimum
    # Encrypt plaintext; null terminator encrypted = key XOR 0x00 = key itself
    encrypted = bytes(b ^ key for b in plaintext)
    # key byte decrypts to 0x00 → null terminator found at position 2 → "ab" (2 chars < 6)
    padded = encrypted + bytes([key]) + bytes(256 - len(encrypted) - 1)
    p8_cmd = f"p8 256 @ 0x{buf_va:x}"

    ops = _basic_xor_loop(key=key, buf_va=buf_va)
    r2m = _r2({"0x401000": _pdf(ops)}, {p8_cmd: padded.hex()})
    findings = _run(r2m, [_func()])
    # Finding still emitted (loop detected), but no decrypted string shown
    if findings:
        assert "Decrypted string:" not in findings[0].detail


def test_c14_gdb_break_command_in_detail():
    """GDB break command for the function address must appear in the detail."""
    ops = _basic_xor_loop(key=0x3c)
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func(addr=0x401000)])
    assert "GDB:" in findings[0].detail or "break" in findings[0].detail


# ===========================================================================
# Group D — flag_match and confidence
# ===========================================================================

def test_d15_flag_match_true_when_decrypted_is_flag():
    """flag_match must be True when decrypted text contains 'flag{'."""
    buf_va = 0x402000
    key = 0x13
    plaintext = b"flag{xor_ftw}\x00" + b"\x00" * (256 - 14)
    encrypted = bytes(b ^ key for b in plaintext)
    p8_cmd = f"p8 256 @ 0x{buf_va:x}"

    ops = _basic_xor_loop(key=key, buf_va=buf_va)
    r2m = _r2({"0x401000": _pdf(ops)}, {p8_cmd: encrypted.hex()})
    findings = _run(r2m, [_func()])
    assert findings
    assert findings[0].flag_match, "flag_match must be True for decrypted flag"


def test_d16_flag_match_false_when_no_flag():
    """flag_match must be False when decrypted text has no flag pattern."""
    buf_va = 0x402000
    key = 0x42
    plaintext = b"hello_world_xyz\x00" + bytes(256 - 16)
    encrypted = bytes(b ^ key for b in plaintext)
    p8_cmd = f"p8 256 @ 0x{buf_va:x}"

    ops = _basic_xor_loop(key=key, buf_va=buf_va)
    r2m = _r2({"0x401000": _pdf(ops)}, {p8_cmd: encrypted.hex()})
    findings = _run(r2m, [_func()])
    assert findings
    assert not findings[0].flag_match


def test_d17_confidence_higher_when_decrypted():
    """Confidence must be >= 0.80 when a decrypted string is found."""
    buf_va = 0x402000
    key = 0x42
    plaintext = b"secret_string_abc\x00" + bytes(256 - 18)
    encrypted = bytes(b ^ key for b in plaintext)
    p8_cmd = f"p8 256 @ 0x{buf_va:x}"

    ops = _basic_xor_loop(key=key, buf_va=buf_va)
    r2m = _r2({"0x401000": _pdf(ops)}, {p8_cmd: encrypted.hex()})
    findings = _run(r2m, [_func()])
    assert findings
    assert findings[0].confidence >= 0.80


# ===========================================================================
# Group E — Edge cases
# ===========================================================================

def test_e18_same_fn_key_not_emitted_twice():
    """If the same function + key would be detected twice it is deduplicated."""
    # Two XOR ops with same key in same window — should emit only one finding
    ops = [
        _op("xor byte [rdi], 0x42", offset=0x401000),
        _op("inc rdi", offset=0x401002),
        _op("xor byte [rdi], 0x42", offset=0x401003),
        _op("jnz 0x401000", offset=0x401005, jump=0x401000),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    xor_hits = _titled(findings, "xor decryption")
    assert len(xor_hits) == 1


def test_e19_no_xor_loop_produces_no_findings():
    """A function with no XOR instructions produces no findings."""
    ops = [
        _op("mov eax, 0x1", offset=0x401000),
        _op("add eax, ebx", offset=0x401005),
        _op("ret", offset=0x401007),
    ]
    r2m = _r2({"0x401000": _pdf(ops)})
    findings = _run(r2m, [_func()])
    assert not findings


def test_e20_fast_mode_limits_functions_scanned():
    """In fast mode only the first 10 functions are scanned; function 11 is skipped."""
    # Create 12 functions; only first 10 have a XOR loop.
    # Function 11 (index 10) has a XOR loop — must NOT be detected in fast mode.
    funcs = [_func(addr=0x401000 + i * 0x100, name=f"sub_{i}") for i in range(12)]

    # Each of first 10 has a loop, as does index 10 (function 11)
    pdfj_map = {}
    for i in range(11):
        addr = 0x401000 + i * 0x100
        ops = _basic_xor_loop(fn_addr=addr, key=0x42)
        pdfj_map[f"0x{addr:x}"] = _pdf(ops, addr=addr)

    r2m = _r2(pdfj_map)
    fast_findings = _run(r2m, funcs, depth="fast")
    # In fast mode only 10 funcs scanned, so at most 10 findings
    assert len(fast_findings) <= 10
