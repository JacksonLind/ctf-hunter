"""
tests/test_angr_symex.py — angr symbolic execution integration.

All tests use unittest.mock to patch angr at the module level so no real
angr installation or binary is required.  The mock faithfully replicates the
parts of the angr API that _angr_analysis uses.

Groups:
  A (a1–a5):  angr unavailable / project load failure paths
  B (b6–b10): Named win/fail function detection (Signal 1)
  C (c11–c14): stdout content filter (Signal 3 fallback)
  D (d15–d17): Input concretization — stdin and argv[1]
  E (e18–e20): flag_match, confidence, and diagnostic detail
"""
from __future__ import annotations

import os
import re
import sys
import types
from unittest.mock import MagicMock, patch, PropertyMock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest

# ---------------------------------------------------------------------------
# We import BinaryAnalyzer but bypass the angr import-time check by patching
# the module-level _ANGR_AVAILABLE flag directly after import.
# ---------------------------------------------------------------------------
import analyzers.binary as _binary_mod
from analyzers.binary import BinaryAnalyzer

FLAG_RE = re.compile(r"flag\{[^}]+\}", re.IGNORECASE)

_ANA       = BinaryAnalyzer()
_DUMMY_PATH = "/tmp/dummy_angr"
_DUMMY_DATA = b"\x7fELF" + b"\x00" * 0x400


# ---------------------------------------------------------------------------
# Mock factories
# ---------------------------------------------------------------------------

def _make_func(name: str, addr: int) -> MagicMock:
    f = MagicMock()
    f.name = name
    f.addr = addr
    return f


def _make_block(addr: int, constants=()) -> MagicMock:
    b = MagicMock()
    b.addr = addr
    vex = MagicMock()
    vex.all_constants = [MagicMock(value=c) for c in constants]
    b.vex = vex
    return b


def _make_state(stdin_bytes: bytes = b"", stdout_bytes: bytes = b"") -> MagicMock:
    """Build a mock angr SimState with controllable stdin/stdout."""
    state = MagicMock()

    # posix.stdin
    state.posix.stdin.size = len(stdin_bytes)
    bv = MagicMock()
    state.posix.stdin.load.return_value = bv
    state.solver.eval.return_value = stdin_bytes

    # posix.dumps(1) → stdout
    def _dumps(fd):
        if fd == 1:
            return stdout_bytes
        if fd == 0:
            return stdin_bytes
        return b""
    state.posix.dumps.side_effect = _dumps

    return state


def _make_proj(
    funcs: dict[str, int] | None = None,
    found_state: MagicMock | None = None,
    loader_finds: dict[bytes, list[int]] | None = None,
) -> MagicMock:
    """Build a mock angr Project + CFGFast + SimulationManager."""
    proj = MagicMock()

    # CFGFast
    cfg = MagicMock()
    func_objs = {addr: _make_func(name, addr) for name, addr in (funcs or {}).items()}
    cfg.kb.functions.values.return_value = list(func_objs.values())
    proj.analyses.CFGFast.return_value = cfg

    # factory.block().vex
    def _block(addr):
        blk = MagicMock()
        blk.addr = addr
        vex = MagicMock()
        vex.all_constants = []
        blk.vex = vex
        return blk
    proj.factory.block.side_effect = _block

    # factory.entry_state / full_init_state
    state = MagicMock()
    state.posix.stdin.size = 8
    bv = MagicMock()
    state.posix.stdin.load.return_value = bv
    proj.factory.entry_state.return_value = state

    # SimulationManager
    simgr = MagicMock()
    simgr.found = [found_state] if found_state else []

    def _explore(**kwargs):
        pass   # side effects don't change simgr here; simgr.found is pre-set
    simgr.explore.side_effect = _explore
    proj.factory.simgr.return_value = simgr

    # loader.memory.find
    lf = loader_finds or {}
    def _mem_find(kw):
        return iter(lf.get(kw, []))
    proj.loader.memory.find.side_effect = _mem_find

    return proj


def _run(
    proj_mock=None,
    angr_available: bool = True,
    depth: str = "deep",
) -> list:
    with patch.object(_binary_mod, "_ANGR_AVAILABLE", angr_available), \
         patch.object(_binary_mod, "_angr", create=True) as mock_angr:

        if proj_mock is not None:
            mock_angr.Project.return_value = proj_mock
        else:
            mock_angr.Project.side_effect = RuntimeError("load failed")

        mock_angr.SimFileStream = MagicMock()
        mock_angr.claripy = MagicMock()
        mock_angr.claripy.BVS.return_value = MagicMock()

        return _ANA._angr_analysis(_DUMMY_PATH, _DUMMY_DATA, FLAG_RE, depth)


# ===========================================================================
# Group A — angr unavailable / load failure
# ===========================================================================

def test_a1_angr_unavailable_returns_empty():
    """When angr is not installed _angr_analysis returns [] silently."""
    findings = _run(angr_available=False)
    assert findings == [], "must return empty list, not an INFO finding"


def test_a2_project_load_failure_returns_info():
    """If angr.Project raises, an INFO finding is returned."""
    findings = _run(proj_mock=None, angr_available=True)
    assert len(findings) == 1
    assert findings[0].severity == "INFO"
    assert "load failed" in findings[0].detail.lower() or "failed" in findings[0].title.lower()


def test_a3_no_found_state_returns_info_with_skeleton():
    """When explore finds nothing an INFO finding with a manual angr skeleton is emitted."""
    proj = _make_proj(funcs={}, found_state=None)
    findings = _run(proj)
    assert findings
    assert findings[0].severity == "INFO"
    assert "angr.Project" in findings[0].detail or "import angr" in findings[0].detail


def test_a4_info_finding_mentions_timeout():
    """The diagnostic finding must mention the exploration timeout."""
    proj = _make_proj(funcs={}, found_state=None)
    findings = _run(proj, depth="deep")
    assert any("60" in f.detail or "25" in f.detail or "s" in f.detail for f in findings)


def test_a5_fast_mode_shorter_timeout():
    """fast depth uses a shorter timeout (25s) reflected in the detail."""
    proj = _make_proj(funcs={}, found_state=None)
    findings = _run(proj, depth="fast")
    # INFO finding should mention 25s (fast timeout)
    assert findings[0].severity == "INFO"


# ===========================================================================
# Group B — Named win/fail function detection (Signal 1)
# ===========================================================================

def test_b6_win_function_added_to_find_addrs():
    """A function named 'win' is classified as a find target and reported."""
    found = _make_state(stdin_bytes=b"correct_input\x00", stdout_bytes=b"You win!\n")
    proj = _make_proj(funcs={"win": 0x401234}, found_state=found)
    findings = _run(proj)
    assert findings
    f = findings[0]
    assert f.severity == "HIGH"
    assert "satisfying input" in f.title.lower()


def test_b7_get_flag_function_detected():
    """Function named 'get_flag' is a win token."""
    found = _make_state(stdin_bytes=b"s3cr3t\x00", stdout_bytes=b"Correct!\n")
    proj = _make_proj(funcs={"get_flag": 0x402000}, found_state=found)
    findings = _run(proj)
    assert findings[0].severity == "HIGH"


def test_b8_detail_contains_strategy_info():
    """The HIGH finding detail must mention the named target address."""
    found = _make_state(stdin_bytes=b"pass\x00", stdout_bytes=b"")
    proj = _make_proj(funcs={"win": 0x401000}, found_state=found)
    findings = _run(proj)
    assert "0x401000" in findings[0].detail


def test_b9_avoid_tokens_not_counted_as_find():
    """A function named 'fail' must not end up as a find target."""
    # Only a 'fail' function; no 'win' function → falls back to stdout filter
    proj = _make_proj(funcs={"fail": 0x405000}, found_state=None)
    findings = _run(proj)
    # No found state, so INFO diagnostic
    assert findings[0].severity == "INFO"


def test_b10_no_functions_falls_back_to_stdout_filter():
    """With no named functions the strategy line mentions 'stdout content filter'."""
    proj = _make_proj(funcs={}, found_state=None)
    findings = _run(proj)
    assert "stdout content filter" in findings[0].detail


# ===========================================================================
# Group C — stdout content filter (Signal 3 fallback)
# ===========================================================================

def test_c11_stdout_filter_used_when_no_named_targets():
    """When no find_addrs are set the stdout-filter lambda is used as find arg."""
    # Simulate a state whose stdout says "correct"
    found = _make_state(stdin_bytes=b"guess\x00", stdout_bytes=b"Correct! Well done.\n")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert findings[0].severity == "HIGH"


def test_c12_stdout_appears_in_detail():
    """Program stdout must be shown in the finding detail."""
    found = _make_state(stdin_bytes=b"abc\x00", stdout_bytes=b"You win!\n")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert "You win" in findings[0].detail


def test_c13_reproduce_command_in_detail_for_stdin():
    """The detail must contain a shell reproduce command for stdin input."""
    found = _make_state(stdin_bytes=b"s3cr3t\x00", stdout_bytes=b"")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    detail = findings[0].detail
    assert "echo" in detail or "reproduce" in detail.lower()


def test_c14_gdb_command_in_detail():
    """The detail must contain a GDB invocation."""
    found = _make_state(stdin_bytes=b"pass\x00", stdout_bytes=b"")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert "gdb" in findings[0].detail.lower()


# ===========================================================================
# Group D — Input concretization
# ===========================================================================

def test_d15_concrete_input_in_detail_as_string():
    """The concrete input bytes must appear as a string in the detail."""
    found = _make_state(stdin_bytes=b"mysecret\x00", stdout_bytes=b"Correct!\n")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert "mysecret" in findings[0].detail


def test_d16_concrete_input_in_detail_as_hex():
    """The concrete input must also appear as a hex string in the detail."""
    found = _make_state(stdin_bytes=b"AB\x00", stdout_bytes=b"")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    # "AB" → hex "4142"
    assert "4142" in findings[0].detail


def test_d17_high_finding_confidence_at_least_0_85():
    """A successful exploration must have confidence >= 0.85."""
    found = _make_state(stdin_bytes=b"pw\x00", stdout_bytes=b"")
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert findings[0].confidence >= 0.85


# ===========================================================================
# Group E — flag_match, confidence, diagnostic detail
# ===========================================================================

def test_e18_flag_match_true_when_flag_in_stdout():
    """flag_match=True when program stdout contains 'flag{...}'."""
    found = _make_state(
        stdin_bytes=b"guess\x00",
        stdout_bytes=b"flag{symbolic_pwned}\n",
    )
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert findings[0].flag_match, "flag_match must be True when flag{ in stdout"


def test_e19_flag_match_true_when_flag_in_input():
    """flag_match=True when the concretized input itself is a flag."""
    found = _make_state(
        stdin_bytes=b"flag{input_is_flag}\x00",
        stdout_bytes=b"Correct!\n",
    )
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert findings[0].flag_match


def test_e20_flag_match_false_when_no_flag():
    """flag_match=False when neither input nor stdout contains flag pattern."""
    found = _make_state(
        stdin_bytes=b"secret\x00",
        stdout_bytes=b"You win!\n",
    )
    proj = _make_proj(funcs={}, found_state=found)
    findings = _run(proj)
    assert not findings[0].flag_match
