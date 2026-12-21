"""
tests/test_hash_crack.py — Hash identification + cracking for CryptoAnalyzer.

Groups:
  A (a1–a6):  hash type identification
  B (b7–b12): hash cracking (wordlist / CTF passwords)
  C (c13–c16): flag-match on cracked plaintext + KeyRegistry
  D (d17–d20): depth-gating, SHA3 / RIPEMD-160 alternatives
"""
from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from analyzers.crypto import (
    CryptoAnalyzer,
    _md5, _sha1, _sha224, _sha256, _sha384, _sha512,
    _sha3_256, _sha3_512, _ripemd160, _ntlm, _mysql_hash,
)
from core.key_registry import KeyRegistry

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FLAG_RE = re.compile(r"flag\{[^}]+\}", re.IGNORECASE)
DEEP = "deep"
FAST = "fast"


def _tmp(content: str) -> str:
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write(content)
    f.close()
    return f.name


def _run(content: str, depth: str = DEEP, session=None) -> list:
    path = _tmp(content)
    try:
        return CryptoAnalyzer().analyze(path, FLAG_RE, depth, None, session=session)
    finally:
        Path(path).unlink(missing_ok=True)


def _titles(findings) -> list[str]:
    return [f.title for f in findings]


def _by_title(findings, substr: str):
    return [f for f in findings if substr.lower() in f.title.lower()]


def _cracked(findings) -> list:
    """Return findings that represent a successful crack (not an 'uncracked' template)."""
    return [f for f in findings if "cracked" in f.title.lower() and "uncracked" not in f.title.lower()]


def _make_session():
    s = SimpleNamespace()
    s.key_registry = KeyRegistry()
    return s


# ── Pre-computed hashes ─────────────────────────────────────────────────────

MD5_FLAG      = _md5("flag")        # "flag" → 327a6c4304ad5938eaf0efb6cc3e53dc
MD5_PASSWORD  = _md5("password")    # 5f4dcc3b5aa765d61d8327deb882cf99
SHA1_ADMIN    = _sha1("admin")      # d033e22ae348aeb5660fc2140aec35850c4da997
SHA224_TEST   = _sha224("test")     # 90a3ed9e32b2aaf4c61c410eb925426119e1a9dc53d4286ade99a809
SHA256_SECRET = _sha256("secret")   # 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b
SHA384_HELLO  = _sha384("hello")    # 59e1748…
SHA512_PASS   = _sha512("password") # b109f3b…
NTLM_ADMIN    = _ntlm("admin")                        # computed via _md4_pure fallback
MYSQL_PASS    = _mysql_hash("password")               # *2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19
SHA3_256_CTF  = _sha3_256("ctf")    # a00e942d…
SHA3_512_CTF  = _sha3_512("ctf")    # 2377dc2b…
RIPEMD_PASS   = _ripemd160("password") or ""


# ===========================================================================
# Group A — Hash type identification
# ===========================================================================

def test_a1_md5_identified():
    findings = _run(f"hash: {MD5_PASSWORD}")
    assert any("MD5" in f.title for f in findings)


def test_a2_sha1_identified():
    findings = _run(f"hash: {SHA1_ADMIN}")
    assert any("SHA1" in f.title for f in findings)


def test_a3_sha224_identified():
    findings = _run(f"sha224: {SHA224_TEST}")
    assert any("SHA224" in f.title for f in findings)


def test_a4_sha256_identified():
    findings = _run(f"hash: {SHA256_SECRET}")
    assert any("SHA256" in f.title for f in findings)


def test_a5_sha384_identified():
    findings = _run(f"sha384: {SHA384_HELLO}")
    assert any("SHA384" in f.title for f in findings)


def test_a6_sha512_identified():
    findings = _run(f"hash: {SHA512_PASS}")
    assert any("SHA512" in f.title for f in findings)


# ===========================================================================
# Group B — Hash cracking
# ===========================================================================

def test_b7_md5_cracked_ctf_password():
    """'flag' is in _CTF_PASSWORDS → cracks immediately even in fast mode."""
    findings = _run(f"md5={MD5_FLAG}", depth=FAST)
    cracked = _cracked(findings)
    assert cracked, "MD5 of 'flag' should crack from built-in list"
    assert "flag" in cracked[0].detail


def test_b8_md5_cracked_wordlist():
    """'password' is in rockyou top-1000 → cracks in deep mode."""
    findings = _run(f"hash: {MD5_PASSWORD}")
    cracked = _cracked(findings)
    assert cracked, "MD5 of 'password' should crack from wordlist"
    assert "password" in cracked[0].detail


def test_b9_sha256_cracked_wordlist():
    findings = _run(f"hash: {SHA256_SECRET}")
    cracked = _cracked(findings)
    assert cracked, "SHA256 of 'secret' should crack from wordlist"
    assert "secret" in cracked[0].detail


def test_b10_sha1_cracked_ctf_password():
    """'admin' is in _CTF_PASSWORDS."""
    findings = _run(f"sha1={SHA1_ADMIN}", depth=FAST)
    cracked = _cracked(findings)
    assert cracked
    assert "admin" in cracked[0].detail


def test_b11_ntlm_cracked():
    findings = _run(f"ntlm: {NTLM_ADMIN}")
    cracked = _cracked(findings)
    assert cracked, "NTLM of 'admin' should crack"
    assert "admin" in cracked[0].detail


def test_b12_mysql_cracked():
    findings = _run(f"mysql: {MYSQL_PASS}")
    cracked = _cracked(findings)
    assert cracked, "MySQL hash of 'password' should crack"
    assert "password" in cracked[0].detail


# ===========================================================================
# Group C — Flag-match on cracked plaintext + KeyRegistry
# ===========================================================================

def test_c13_cracked_flag_plaintext_sets_flag_match():
    """A hash whose plaintext IS a flag value should have flag_match=True."""
    # MD5 of the literal string "flag{cracked_hash}".
    # Include the plaintext in the file so file_candidates (deep mode) can crack it.
    flag_val = "flag{cracked_hash}"
    flag_hash = _md5(flag_val)
    findings = _run(f"hash: {flag_hash}\n{flag_val}")
    cracked = _cracked(findings)
    assert cracked, "should crack the hash (flag string is in file-string candidates)"
    assert cracked[0].flag_match, "flag_match must be True when plaintext contains a flag"


def test_c14_cracked_hash_registered_in_keyregistry():
    """Cracked hash plaintext must be stored in the session KeyRegistry."""
    session = _make_session()
    _run(f"md5={MD5_FLAG}", session=session)
    candidates = session.key_registry.get_candidates()
    values = [c.value for c in candidates]
    assert "flag" in values, "cracked plaintext 'flag' must be in KeyRegistry"


def test_c15_multiple_hashes_in_one_file():
    """Both hashes in a multi-hash file should be identified."""
    content = f"first={MD5_FLAG}\nsecond={SHA1_ADMIN}\n"
    findings = _run(content)
    identified = [f for f in findings if "hash found" in f.title.lower() or "cracked" in f.title.lower()]
    hash_vals = " ".join(f.detail for f in identified)
    assert MD5_FLAG in hash_vals
    assert SHA1_ADMIN in hash_vals


def test_c16_uncracked_hash_emits_hashcat_template():
    """A hash that cannot be cracked should produce a hashcat command finding."""
    # This SHA256 of a random high-entropy string won't be in any wordlist
    obscure_hash = _sha256("v3rY_0bscur3_P@ssw0rd_th@t_1s_n0t_1n_w0rdl1st")
    findings = _run(f"hash: {obscure_hash}")
    hc = [f for f in findings if "hashcat" in f.title.lower()]
    assert hc, "should emit hashcat template for uncracked hash in deep mode"
    assert "hashcat" in hc[0].detail.lower()
    assert "-m 1400" in hc[0].detail   # SHA256 hashcat mode


# ===========================================================================
# Group D — Depth-gating, SHA3 / RIPEMD-160 alternatives
# ===========================================================================

_MD5_SUNSHINE = _md5("sunshine")   # in rockyou_top1000 but NOT in _CTF_PASSWORDS


def test_d17_fast_mode_does_not_try_full_wordlist():
    """In fast mode, 'sunshine' (wordlist-only) must NOT crack the MD5."""
    # 'sunshine' is in rockyou_top1000 but not in _CTF_PASSWORDS, so fast mode misses it
    findings = _run(f"hash: {_MD5_SUNSHINE}", depth=FAST)
    cracked = _cracked(findings)
    assert not cracked, "fast mode should not crack wordlist-only passwords"


def test_d18_deep_mode_uses_full_wordlist():
    """In deep mode, 'sunshine' (rockyou_top1000) must crack the MD5."""
    findings = _run(f"hash: {_MD5_SUNSHINE}", depth=DEEP)
    cracked = _cracked(findings)
    assert cracked, "deep mode must crack 'sunshine' from wordlist"


def test_d19_sha3_256_cracks_under_sha256_label():
    """SHA3-256 has the same hex length as SHA256; the crack must still succeed."""
    findings = _run(f"hash: {SHA3_256_CTF}")
    # 'ctf' is in _CTF_PASSWORDS, so fast mode is fine
    cracked = _cracked(findings)
    assert cracked, "SHA3-256 of 'ctf' should crack via SHA256-length slot"
    assert "ctf" in cracked[0].detail


def test_d20_ripemd160_cracks_under_sha1_label():
    """RIPEMD-160 has the same hex length as SHA1; the crack must succeed."""
    if not RIPEMD_PASS:
        pytest.skip("ripemd160 not available on this OpenSSL build")
    findings = _run(f"hash: {RIPEMD_PASS}")
    cracked = _cracked(findings)
    assert cracked, "RIPEMD-160 of 'password' should crack via SHA1-length slot"
    assert "password" in cracked[0].detail
