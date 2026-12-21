"""
Disassembly analyzer: r2pipe (radare2) primary engine with Capstone linear fallback.

Supports ELF, PE, and .so files.  Extracts imports, exports, relocations, GOT
entries, a consolidated Symbol Map, per-function CFGs, decompilation output,
crypto-constant fingerprints, xref-mapped strings, and .so-specific constructor
/ DWARF / LD_PRELOAD analysis.  Falls back to the original Capstone linear
disassembler when r2pipe / radare2 are not installed.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import List, Optional

from core.report import Finding
from core.ai_client import AIClient
from .base import Analyzer

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Imports that are commonly abused in CTF pwn/exploit challenges
_DANGEROUS_IMPORTS: set[str] = {
    "system", "execve", "gets", "strcpy", "printf",
    "read", "mmap", "mprotect",
}

# Exports that indicate an LD_PRELOAD hooking library (intercepts libc calls)
_LD_PRELOAD_HOOKS: set[str] = {
    "malloc", "free", "calloc", "realloc",
    "open", "close", "read", "write",
    "connect", "send", "recv",
    "fopen", "fclose", "fread", "fwrite",
}

# Minimum separation (bytes) between two hits of the same crypto pattern before
# a second finding is emitted.  256 bytes is chosen because a crypto table
# (e.g. AES S-box = 256 bytes) repeated back-to-back or padded to an
# alignment boundary will appear within this window and should be counted as a
# single instance rather than generating two separate findings.
_CRYPTO_DEDUP_WINDOW = 256

# ---------------------------------------------------------------------------
# Validation fingerprinting constants (Step 9)
# ---------------------------------------------------------------------------

# Output strings that appear adjacent to validation logic.
# Values are suspicion weights — higher = stronger signal.
_WIN_LOSE_STRINGS: dict[str, int] = {
    "correct":        3,
    "incorrect":      3,
    "wrong":          3,
    "invalid":        2,
    "success":        3,
    "fail":           2,
    "flag{":          4,
    "congratulation": 3,
    "well done":      3,
    "nope":           2,
    "try again":      2,
    "good job":       2,
    "you win":        3,
    "access granted": 3,
    "access denied":  3,
    "nice try":       2,
    "the flag is":    4,
    "bad password":   3,
    "wrong password": 3,
}

# Standard libc comparison functions most commonly used for flag validation.
_CMP_FUNC_NAMES: frozenset[str] = frozenset({
    "strcmp", "strncmp", "memcmp", "strncasecmp", "strcasecmp", "bcmp",
})

# ---------------------------------------------------------------------------
# Anti-debugging detection constants (Step 10)
# ---------------------------------------------------------------------------
# Each entry: import_name → (display_name, description, severity, bypass_lines)
_ANTIDEBUG_IMPORT_DB: dict[str, tuple[str, str, str, list[str]]] = {
    # ── Linux ──────────────────────────────────────────────────────────────
    "ptrace": (
        "ptrace anti-debug (Linux)",
        "ptrace(PTRACE_TRACEME, 0, 0, 0) returns -1 if the process is already "
        "being traced. The binary likely exits or misbehaves when this call fails.",
        "HIGH",
        [
            "GDB — intercept the syscall and force a clean return:",
            "  catch syscall ptrace",
            "  commands",
            "    silent",
            "    set $rax = 0",
            "    continue",
            "  end",
        ],
    ),
    # ── Windows ────────────────────────────────────────────────────────────
    "IsDebuggerPresent": (
        "IsDebuggerPresent (Windows PEB check)",
        "Reads the BeingDebugged byte from the Process Environment Block. "
        "Returns 1 when any user-mode debugger is attached.",
        "HIGH",
        [
            "x64dbg: ScyllaHide plugin patches this automatically.",
            "Manual — force return value to 0:",
            "  GDB/WinDbg: break IsDebuggerPresent; set $rax = 0; ret",
            "  Or: NOP the test/jnz instruction after the call.",
        ],
    ),
    "CheckRemoteDebuggerPresent": (
        "CheckRemoteDebuggerPresent (Windows)",
        "Wraps NtQueryInformationProcess(ProcessDebugPort) to check for a "
        "remote or kernel-mode debugger.",
        "HIGH",
        [
            "x64dbg: ScyllaHide handles this.",
            "Manual: after the call, write 0 to the BOOL* output parameter.",
        ],
    ),
    "NtQueryInformationProcess": (
        "NtQueryInformationProcess debug check (Windows)",
        "Querying ProcessDebugPort (class 7) or ProcessDebugObjectHandle "
        "(class 30) returns non-zero when a debugger is attached.",
        "HIGH",
        [
            "x64dbg: ScyllaHide patches ProcessDebugPort and ProcessDebugFlags.",
            "Manual: hook the NT call; zero the output buffer for debug classes.",
        ],
    ),
    "OutputDebugStringA": (
        "OutputDebugString anti-debug (Windows, ANSI)",
        "GetLastError() changes after OutputDebugStringA when a debugger is "
        "present, giving a covert debugger-presence signal.",
        "MEDIUM",
        [
            "Patch: NOP the GetLastError call, or invert the conditional branch "
            "that follows it.",
        ],
    ),
    "OutputDebugStringW": (
        "OutputDebugString anti-debug (Windows, wide)",
        "Wide-character variant of the OutputDebugString trick; same mechanism.",
        "MEDIUM",
        [
            "Patch: NOP the GetLastError call, or invert the conditional branch "
            "that follows it.",
        ],
    ),
}

# String literals that appear in binaries performing specific anti-debug checks.
# Each entry: (search_pattern, display_name, description, severity, bypass_lines)
_ANTIDEBUG_STRING_DB: list[tuple[str, str, str, str, list[str]]] = [
    (
        "/proc/self/status",
        "/proc/self/status read (TracerPid check)",
        "Reads /proc/self/status to inspect the TracerPid field. "
        "A non-zero TracerPid indicates gdb, strace, or a similar tracer is attached.",
        "HIGH",
        [
            "Option 1 — LD_PRELOAD shim: intercept open() and return a fake",
            "  status file where TracerPid is 0.",
            "Option 2 — Patch: find the comparison after the TracerPid parse",
            "  and NOP or invert the conditional branch.",
            "Option 3 — GDB: set a hardware watchpoint on the comparison result.",
        ],
    ),
    (
        "TracerPid",
        "TracerPid string literal",
        "The binary contains the literal string 'TracerPid', confirming it parses "
        "/proc/self/status to detect a tracer.",
        "HIGH",
        ["Apply the same /proc/self/status bypass described above."],
    ),
    (
        "/proc/self/stat",
        "/proc/self/stat state-field check",
        "Reads /proc/self/stat; the 3rd field becomes 't' (stopped/traced) "
        "when the process is being stepped through a debugger.",
        "HIGH",
        [
            "LD_PRELOAD intercept on open() returning a fake stat with state 'S'.",
        ],
    ),
    (
        "LINES",
        "Environment variable anti-debug (strace artifact)",
        "strace sets LINES and COLUMNS in the tracee's environment. "
        "Checking for these variables is a lightweight tracer-detection heuristic.",
        "MEDIUM",
        [
            "Unset the variables before running:",
            "  env -u LINES -u COLUMNS ./binary",
        ],
    ),
]

# Raw opcode byte patterns for instruction-based anti-debug techniques.
# Each entry: (opcode_bytes, display_name, description, severity, bypass_lines)
_ANTIDEBUG_INSN_DB: list[tuple[bytes, str, str, str, list[str]]] = [
    (
        bytes([0x0F, 0x31]),
        "RDTSC timing check",
        "Two RDTSC reads with a delta comparison detect single-stepping: a debugger "
        "causes an abnormally large time delta between the two reads.",
        "HIGH",
        [
            "GDB — reduce timing interference:",
            "  set scheduler-locking on",
            "  set displaced-stepping on",
            "Patch: NOP the conditional branch after the delta comparison.",
            "Intel PIN: use a pintool to clamp RDTSC output to a fixed value.",
        ],
    ),
    (
        bytes([0x0F, 0xA2]),
        "CPUID hypervisor/sandbox detection",
        "CPUID(EAX=1) sets bit 31 of ECX when running inside a hypervisor or VM. "
        "Some binaries use this to detect sandboxed environments.",
        "MEDIUM",
        [
            "Patch: after the CPUID instruction, AND ECX with 0x7FFFFFFF to clear "
            "the hypervisor bit before the branch.",
        ],
    ),
    (
        bytes([0xCC]),
        "INT3 self-trap / breakpoint probe",
        "A deliberate INT3 (0xCC) in the code stream triggers SIGTRAP. Under a "
        "debugger this is silently swallowed; under a custom SIGTRAP handler the "
        "binary knows no debugger caught it.",
        "MEDIUM",
        [
            "GDB: handle SIGTRAP nostop pass  # let the handler see it",
            "Patch: NOP the 0xCC byte (replace with 0x90).",
        ],
    ),
]

# Known crypto byte-pattern signatures searched in binary data.
# Each entry: (display_name, byte_sequence, severity)
_CRYPTO_SIGNATURES: list[tuple[str, bytes, str]] = [
    # AES S-box first 16 bytes (little-endian row 0)
    ("AES S-box", bytes([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    ]), "HIGH"),
    # AES inverse S-box first 8 bytes
    ("AES inverse S-box", bytes([
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    ]), "HIGH"),
    # SHA-256 first round constant (0x428a2f98) little-endian
    ("SHA-256 round constants", bytes([0x98, 0x2f, 0x8a, 0x42]), "MEDIUM"),
    # SHA-512 first round constant (0x428a2f98d728ae22) little-endian
    ("SHA-512 round constants", bytes([
        0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42,
    ]), "MEDIUM"),
    # SHA-1 initial hash value H0 (0x67452301) little-endian
    ("SHA-1/MD5 initial hash", bytes([0x01, 0x23, 0x45, 0x67]), "MEDIUM"),
    # CRC32 table first two entries (little-endian)
    ("CRC32 lookup table", bytes([
        0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
    ]), "MEDIUM"),
    # DES initial permutation table (first 8 bytes)
    ("DES permutation table", bytes([
        0x3a, 0x32, 0x2a, 0x22, 0x1a, 0x12, 0x0a, 0x02,
    ]), "MEDIUM"),
    # RC4 identity permutation seed — the sequential 0x00…0x13 byte sequence
    # in .rodata indicates the S-box or identity table used to initialize RC4
    ("RC4 identity table", bytes([
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13,
    ]), "MEDIUM"),
]


# ---------------------------------------------------------------------------
# Helpers shared by both engines
# ---------------------------------------------------------------------------

def _is_supported_binary(data: bytes) -> bool:
    """Return True if *data* looks like an ELF, PE, or shared-object binary."""
    return data[:4] == b"\x7fELF" or data[:2] == b"MZ"


def _get_capstone_arch(data: bytes):
    """Determine capstone arch/mode from ELF/PE header."""
    try:
        import capstone as cs
        if data[:4] == b"\x7fELF":
            ei_class = data[4]  # 1=32, 2=64
            e_machine = struct.unpack_from("<H", data, 18)[0]
            if e_machine == 0x28:   # ARM
                return cs.CS_ARCH_ARM, cs.CS_MODE_ARM
            if e_machine == 0xb7:   # AArch64
                return cs.CS_ARCH_ARM64, cs.CS_MODE_ARM
            if ei_class == 2:
                return cs.CS_ARCH_X86, cs.CS_MODE_64
            return cs.CS_ARCH_X86, cs.CS_MODE_32
        elif data[:2] == b"MZ":
            # Check PE optional header machine field for 32/64
            try:
                pe_off = struct.unpack_from("<I", data, 0x3C)[0]
                machine = struct.unpack_from("<H", data, pe_off + 4)[0]
                if machine == 0x8664:
                    return cs.CS_ARCH_X86, cs.CS_MODE_64
                return cs.CS_ARCH_X86, cs.CS_MODE_32
            except Exception:
                return cs.CS_ARCH_X86, cs.CS_MODE_32
    except ImportError:
        pass
    return None, None


def _find_code_section(data: bytes) -> tuple[int, bytes]:
    """Return (offset, code_bytes) for the first executable section."""
    if data[:4] == b"\x7fELF":
        # ELF: find first SHT_PROGBITS section with EXECINSTR flag
        try:
            ei_class = data[4]
            if ei_class == 2:  # 64-bit
                e_shoff = struct.unpack_from("<Q", data, 40)[0]
                e_shentsize = struct.unpack_from("<H", data, 58)[0]
                e_shnum = struct.unpack_from("<H", data, 60)[0]
                for i in range(min(e_shnum, 40)):
                    sh_off = e_shoff + i * e_shentsize
                    sh_type = struct.unpack_from("<I", data, sh_off + 4)[0]
                    sh_flags = struct.unpack_from("<Q", data, sh_off + 8)[0]
                    sh_offset = struct.unpack_from("<Q", data, sh_off + 24)[0]
                    sh_size = struct.unpack_from("<Q", data, sh_off + 32)[0]
                    SHF_EXECINSTR = 0x4
                    if sh_type == 1 and sh_flags & SHF_EXECINSTR:
                        return sh_offset, data[sh_offset:sh_offset + sh_size]
        except Exception:
            pass
        return 0, data[:4096]
    elif data[:2] == b"MZ":
        try:
            pe_off = struct.unpack_from("<I", data, 0x3C)[0]
            if data[pe_off:pe_off + 4] != b"PE\x00\x00":
                return 0, data[:4096]
            num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
            opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
            sec_tab = pe_off + 24 + opt_size
            for i in range(num_sections):
                sec_off = sec_tab + i * 40
                characteristics = struct.unpack_from("<I", data, sec_off + 36)[0]
                IMAGE_SCN_CNT_CODE = 0x20
                IMAGE_SCN_MEM_EXECUTE = 0x20000000
                if characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE):
                    raw_offset = struct.unpack_from("<I", data, sec_off + 20)[0]
                    raw_size = struct.unpack_from("<I", data, sec_off + 16)[0]
                    return raw_offset, data[raw_offset:raw_offset + raw_size]
        except Exception:
            pass
        return 0, data[:4096]
    return 0, data[:4096]


# ---------------------------------------------------------------------------
# Capstone fallback (original linear disassembly path)
# ---------------------------------------------------------------------------

def _capstone_fallback(
    analyzer: "DisassemblyAnalyzer",
    path: str,
    data: bytes,
    depth: str,
    ai_client: Optional[AIClient],
    findings: List[Finding],
) -> List[Finding]:
    """Run the original Capstone linear disassembly as a fallback engine."""
    import capstone

    arch, mode = _get_capstone_arch(data)
    if arch is None:
        findings.append(analyzer._finding(
            path,
            "Disassembly skipped: unrecognized binary format",
            "",
            severity="INFO",
            confidence=0.1,
        ))
        return findings

    code_offset, code_bytes = _find_code_section(data)
    if not code_bytes:
        findings.append(analyzer._finding(
            path,
            "No executable section found",
            "",
            severity="INFO",
            confidence=0.3,
        ))
        return findings

    try:
        md = capstone.Cs(arch, mode)
        md.detail = False
        if depth == "fast":
            insns = list(md.disasm(code_bytes, code_offset))[:100]
        else:
            insns = list(md.disasm(code_bytes, code_offset))
    except Exception as exc:
        findings.append(analyzer._finding(
            path, f"Disassembly error: {exc}", "", confidence=0.2,
        ))
        return findings

    if not insns:
        findings.append(analyzer._finding(
            path,
            "No instructions disassembled",
            "",
            severity="INFO",
            confidence=0.2,
        ))
        return findings

    lines = [
        f"0x{ins.address:08x}:  {ins.mnemonic:<10} {ins.op_str}"
        for ins in insns
    ]
    asm_text = "\n".join(lines)
    detail = f"Disassembled {len(insns)} instructions from offset 0x{code_offset:x}"

    findings.append(analyzer._finding(
        path,
        f"Disassembly ({len(insns)} instructions, "
        f"arch={'x64' if mode == capstone.CS_MODE_64 else 'x86/ARM'})",
        detail + "\n\n" + asm_text[:3000],
        severity="INFO",
        offset=code_offset,
        confidence=0.6,
    ))

    if depth == "deep" and ai_client and ai_client.available:
        summary = ai_client.explain_disassembly(asm_text)
        if summary:
            findings.append(analyzer._finding(
                path,
                "AI disassembly summary",
                summary,
                severity="MEDIUM",
                offset=code_offset,
                confidence=0.65,
            ))

    # Anti-debug detection (raw-bytes path — r2 not available here)
    _step10_antidebug_detection(None, analyzer, path, data, [], findings)

    return findings


# ---------------------------------------------------------------------------
# r2pipe primary engine – helper steps 4-7
# ---------------------------------------------------------------------------

def _step4_decompile(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    funcs: list,
    depth: str,
    findings: List[Finding],
) -> list[dict]:
    """Step 4 – Decompile each function with r2ghidra (pdgj); fall back to pdf.

    r2ghidra provides C-like pseudocode via the ``pdgj`` command.  Two
    distinct failure modes are handled before falling back to ``pdf``:

    * **Missing ``code`` key** – r2ghidra returned an error object such as
      ``{"error": "cannot decompile indirect jump"}`` with no ``code`` field.
    * **Empty ``code`` value** – r2ghidra returned ``{"code": ""}`` or
      ``{"code": null}`` for functions it cannot represent (e.g. hand-written
      asm, heavily obfuscated code).

    Both cases are caught by normalising the ``cmdj`` result to a dict and
    using ``decomp_dict.get("code") or ""`` so that ``None``, a missing key,
    and an empty string all produce the same falsy value.

    Returns a list of ``{"name", "address", "pseudocode"}`` dicts suitable
    for the Step 8 structured AI payload.
    """
    func_limit = 5 if depth == "fast" else 20
    decompiled: list[dict] = []

    for func in funcs[:func_limit]:
        fname: str = func.get("name", "?")
        faddr: int = func.get("offset", 0) or 0

        # Try r2ghidra JSON decompilation first.  cmdj may return None, a
        # list, or a dict whose "error" key indicates failure — all must
        # fall through to the pdf fallback.
        code = ""
        engine = "r2ghidra"
        try:
            result = r2.cmdj(f"pdgj @ 0x{faddr:x}")
            # Accept only dict results; a list or None means failure.
            decomp_dict = result if isinstance(result, dict) else {}
            # Missing "code" key AND empty/null "code" value both fall through.
            code = (decomp_dict.get("code") or "").strip()
        except Exception:
            code = ""

        if not code:
            # Fallback: plain pdf text output
            try:
                code = (r2.cmd(f"pdf @ 0x{faddr:x}") or "").strip()
                engine = "pdf"
            except Exception:
                code = ""

        if code:
            findings.append(analyzer._finding(
                path,
                f"Decompilation [{engine}]: {fname}",
                code[:3000],
                severity="INFO",
                offset=faddr,
                confidence=0.7,
            ))
            decompiled.append({
                "name": fname,
                "address": faddr,
                "pseudocode": code[:1500],
            })

    return decompiled


def _step5_crypto_constants(
    analyzer: "DisassemblyAnalyzer",
    path: str,
    data: bytes,
    findings: List[Finding],
) -> list[str]:
    """Step 5 – Detect known cryptographic constants via byte-pattern search.

    Searches the raw binary for characteristic byte sequences from common
    cryptographic primitives (AES, SHA-256/512, SHA-1/MD5, CRC32, DES, RC4).

    All non-overlapping occurrences of each pattern are found.  Hits within
    256 bytes of the previous accepted hit for the same pattern are suppressed
    as near-duplicates — this prevents a single OpenSSL-linked binary from
    generating dozens of AES findings that bury legitimate signal.  The
    suppression count is noted in the finding detail.

    Returns a list of detected crypto-primitive labels for the Step 8 AI
    payload.
    """
    detected_labels: list[str] = []

    for label, pattern, severity in _CRYPTO_SIGNATURES:
        # Collect all non-overlapping occurrence offsets.
        all_offsets: list[int] = []
        start = 0
        while True:
            pos = data.find(pattern, start)
            if pos == -1:
                break
            all_offsets.append(pos)
            start = pos + len(pattern)

        if not all_offsets:
            continue

        # Deduplicate: keep only hits that are more than 256 bytes apart from
        # the last accepted hit (sliding window deduplication).
        accepted: list[int] = [all_offsets[0]]
        for off in all_offsets[1:]:
            if off - accepted[-1] > _CRYPTO_DEDUP_WINDOW:
                accepted.append(off)

        suppressed = len(all_offsets) - len(accepted)
        suffix = (
            f" ({suppressed} near-duplicate occurrence(s) suppressed)"
            if suppressed else ""
        )
        for offset in accepted:
            findings.append(analyzer._finding(
                path,
                f"Crypto constant detected: {label}",
                f"Pattern found at file offset 0x{offset:08x} — "
                f"binary likely implements or uses {label}{suffix}",
                severity=severity,
                offset=offset,
                confidence=0.8,
            ))
        detected_labels.append(label)

    return detected_labels


def _step6_xref_strings(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    depth: str,
    findings: List[Finding],
) -> list[str]:
    """Step 6 – Extract strings and map each to the functions that reference it.

    Retrieves all binary strings via ``izj``, then for each string queries
    ``axtj @ <vaddr>`` (analyze cross-references **to** the address) to find
    which code locations reference the string.  ``axtj`` is the correct
    command here — it returns callers of the address — whereas ``axfj``
    (analyze cross-references **from** the address) would follow references
    outward from the string itself, which is not useful for string-to-caller
    mapping.

    Returns the list of formatted cross-reference rows for the Step 8 AI
    payload.
    """
    strings_raw: list = r2.cmdj("izj") or []
    # Limit in fast mode to keep analysis snappy
    str_limit = 30 if depth == "fast" else 150

    xref_rows: list[str] = []
    for sobj in strings_raw[:str_limit]:
        vaddr: int = sobj.get("vaddr", 0) or 0
        string_val: str = sobj.get("string", "")
        if not string_val or not vaddr:
            continue

        try:
            # axtj: cross-references TO this address (i.e. code → string)
            xrefs = r2.cmdj(f"axtj @ 0x{vaddr:x}") or []
        except Exception:
            xrefs = []

        callers = [
            f"0x{x.get('from', 0):08x}" for x in xrefs
            if x.get("from")
        ]
        caller_str = ", ".join(callers[:5]) if callers else "(no xrefs)"
        xref_rows.append(f"  {caller_str}  →  \"{string_val[:80]}\"")

    if xref_rows:
        findings.append(analyzer._finding(
            path,
            f"Xref-mapped strings ({len(xref_rows)} shown)",
            "\n".join(xref_rows),
            severity="INFO",
            confidence=0.65,
        ))

    return xref_rows


def _step7_so_specifics(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    data: bytes,
    findings: List[Finding],
) -> None:
    """Step 7 – .so-specific analysis: constructors, DWARF, LD_PRELOAD detection.

    Constructor functions (.init_array / .ctors):
        Functions registered in ``.init_array`` or ``.ctors`` ELF sections run
        *before* ``main`` and are a favourite CTF hiding place.  We locate
        these sections via ``iSj``, read the function-pointer array from the
        binary, resolve each pointer to a symbol name via ``fd @ <addr>``, and
        emit HIGH-severity findings for each constructor.

    DWARF debug information:
        If the .so retains DWARF sections (``.debug_*``) the binary was built
        without stripping.  We surface source file names extracted via
        ``idpj`` (r2 DWARF parser) as INFO findings.

    LD_PRELOAD indicator:
        A shared library that exports the same symbol names as libc (``open``,
        ``read``, ``write``, ``malloc``, …) is almost certainly designed to be
        injected via ``LD_PRELOAD`` to intercept calls.  We flag any overlap
        with the well-known hook set.
    """
    # ------------------------------------------------------------------ #
    # 7a – Constructor detection (.init_array / .ctors)                    #
    # ------------------------------------------------------------------ #
    sections_raw: list = r2.cmdj("iSj") or []

    # Section types that hold constructor function pointers
    ctor_section_names = {".init_array", ".ctors", "__mod_init_func"}
    ctor_sections = [
        s for s in sections_raw
        if s.get("name", "") in ctor_section_names
    ]

    for sec in ctor_sections:
        sec_name: str = sec.get("name", "")
        sec_vaddr: int = sec.get("vaddr", 0) or 0
        sec_paddr: int = sec.get("paddr", 0) or 0
        sec_size: int = sec.get("size", 0) or 0

        # Read pointer-sized entries from the raw binary.
        # Guard against truncated / non-ELF data before accessing the ELF
        # class byte at index 4 (1=32-bit, 2=64-bit).
        ptr_size = 8 if (len(data) > 4 and data[:4] == b"\x7fELF" and data[4] == 2) else 4
        fmt = "<Q" if ptr_size == 8 else "<I"
        n_ptrs = sec_size // ptr_size

        ctor_details: list[str] = []
        for i in range(min(n_ptrs, 32)):
            offset = sec_paddr + i * ptr_size
            if offset + ptr_size > len(data):
                break
            try:
                fn_ptr = struct.unpack_from(fmt, data, offset)[0]
            except struct.error:
                break
            if fn_ptr == 0:
                continue
            # Resolve symbol name from r2
            try:
                sym_name = (r2.cmd(f"fd @ 0x{fn_ptr:x}") or "").strip()
            except Exception:
                sym_name = ""
            sym_name = sym_name or f"sub_0x{fn_ptr:x}"
            ctor_details.append(f"  0x{fn_ptr:08x}  {sym_name}")

        if ctor_details:
            findings.append(analyzer._finding(
                path,
                f"Constructor functions in {sec_name} "
                f"({len(ctor_details)} entries)",
                "\n".join(ctor_details),
                severity="HIGH",
                offset=sec_vaddr,
                confidence=0.85,
            ))

    # ------------------------------------------------------------------ #
    # 7b – DWARF debug information                                         #
    # ------------------------------------------------------------------ #
    debug_sections = [
        s.get("name", "") for s in sections_raw
        if s.get("name", "").startswith(".debug_")
    ]

    if debug_sections:
        # Try to extract DWARF compilation-unit info via r2's idpj
        dwarf_detail_lines: list[str] = [
            f"Debug sections present: {', '.join(debug_sections[:10])}"
        ]
        try:
            dwarf_raw = r2.cmdj("idpj") or []
            for cu in dwarf_raw[:20]:
                comp_dir = cu.get("comp_dir", "")
                producer = cu.get("producer", "")
                lang = cu.get("language", "")
                src = cu.get("name", "")
                if src or comp_dir:
                    dwarf_detail_lines.append(
                        f"  CU: {src}  dir={comp_dir}  lang={lang}  "
                        f"compiler={producer}"
                    )
        except Exception:
            pass

        findings.append(analyzer._finding(
            path,
            "DWARF debug info present (binary not stripped)",
            "\n".join(dwarf_detail_lines),
            severity="INFO",
            confidence=0.75,
        ))

    # ------------------------------------------------------------------ #
    # 7c – LD_PRELOAD hook indicator                                       #
    # ------------------------------------------------------------------ #
    try:
        exports_raw: list = r2.cmdj("iEj") or []
    except Exception:
        exports_raw = []

    export_names: set[str] = set()
    for exp in exports_raw:
        raw_name: str = exp.get("name", "")
        # Strip leading underscores to normalize (e.g. _open -> open)
        export_names.add(raw_name.lstrip("_"))

    hooked = sorted(export_names & _LD_PRELOAD_HOOKS)
    if hooked:
        findings.append(analyzer._finding(
            path,
            f"LD_PRELOAD hook library detected ({len(hooked)} libc symbol(s) overridden)",
            "Exported symbols that shadow libc: " + ", ".join(hooked) + "\n"
            "This .so is likely injected via LD_PRELOAD to intercept system calls.",
            severity="HIGH",
            confidence=0.9,
        ))


# ---------------------------------------------------------------------------
# Step 9 – Validation function fingerprinting
# ---------------------------------------------------------------------------

def _step9_validation_fingerprint(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    depth: str,
    funcs: list,
    imports_raw: list,
    findings: List[Finding],
) -> None:
    """Step 9 – Identify the flag validation routine via three combined signals.

    Signal 1 — Comparison import callers:
        Finds functions that call strcmp / strncmp / memcmp.  These are the
        most common flag-checking patterns in CTF rev challenges.  Each caller
        receives +3 suspicion points.

    Signal 2 — Win/lose string proximity:
        Finds functions that reference strings like "Correct!", "Wrong",
        "flag{…", etc.  Weight ranges from 2 (weak) to 4 (very strong).

    Signal 3 — CMP-immediate loops:
        Scans per-function disassembly (pdfj) for ``cmp <reg>, <imm>``
        instructions where the immediate falls in printable ASCII range
        (0x20–0x7e).  Character-by-character validation typically produces a
        dense cluster of such comparisons against the expected flag bytes.
        Bonus: +0.4 per unique ASCII immediate, capped at +3.

    Results are ranked by total suspicion score.  The top candidate receives
    a HIGH-severity finding containing:
      - All evidence bullets
      - Extracted comparison-target characters (if Signal 3 fires)
      - Ready-to-use GDB breakpoint commands
      - A minimal pwntools interaction template
    """
    # Build function-address → name lookup
    func_name_map: dict[int, str] = {
        f.get("offset", 0): f.get("name", f"sub_0x{f.get('offset', 0):x}")
        for f in funcs
        if f.get("offset")
    }

    # addr → {score, name, evidence, cmp_targets, call_sites}
    _scores: dict[int, dict] = {}

    def _ensure(addr: int, name: str) -> dict:
        if addr not in _scores:
            _scores[addr] = {
                "name":       name,
                "score":      0.0,
                "evidence":   [],
                "cmp_targets":[],
                "call_sites": [],
            }
        return _scores[addr]

    def _fn_at(call_site: int) -> tuple[int, str]:
        """Return (fn_start_addr, fn_name) for the function containing call_site."""
        try:
            fi = r2.cmdj(f"afij @ 0x{call_site:x}")
            if isinstance(fi, list) and fi:
                fi = fi[0]
            if isinstance(fi, dict):
                fn_addr = fi.get("offset", call_site)
                fn_name = fi.get("name",
                                 func_name_map.get(fn_addr, f"sub_0x{fn_addr:x}"))
                return fn_addr, fn_name
        except Exception:
            pass
        return call_site, func_name_map.get(call_site, f"sub_0x{call_site:x}")

    max_callers = 8 if depth == "fast" else 20

    # ------------------------------------------------------------------ #
    # Signal 1: Comparison import callers                                  #
    # ------------------------------------------------------------------ #
    for imp in imports_raw:
        raw_name: str = imp.get("name", "")
        base_name = raw_name.split("@")[0].lstrip("_").lower()
        if base_name not in _CMP_FUNC_NAMES:
            continue

        plt: int = imp.get("plt", imp.get("vaddr", 0)) or 0
        if not plt:
            continue

        try:
            xrefs = r2.cmdj(f"axtj @ 0x{plt:x}") or []
        except Exception:
            continue

        for xref in xrefs[:max_callers]:
            cs: int = xref.get("from", 0)
            if not cs:
                continue
            fn_addr, fn_name = _fn_at(cs)
            entry = _ensure(fn_addr, fn_name)
            entry["score"] += 3.0
            entry["evidence"].append(f"calls {raw_name} at 0x{cs:x}")
            entry["call_sites"].append(cs)

    # ------------------------------------------------------------------ #
    # Signal 2: Win/lose string proximity                                  #
    # ------------------------------------------------------------------ #
    try:
        strings_raw: list = r2.cmdj("izj") or []
    except Exception:
        strings_raw = []

    for sobj in strings_raw:
        val: str = sobj.get("string", "")
        vaddr: int = sobj.get("vaddr", 0) or 0
        if not val or not vaddr:
            continue

        val_lower = val.lower()
        weight = 0
        matched = ""
        for pattern, w in _WIN_LOSE_STRINGS.items():
            if pattern in val_lower:
                if w > weight:
                    weight = w
                    matched = pattern
        if not weight:
            continue

        try:
            xrefs = r2.cmdj(f"axtj @ 0x{vaddr:x}") or []
        except Exception:
            xrefs = []

        for xref in xrefs[:max_callers]:
            cs = xref.get("from", 0)
            if not cs:
                continue
            fn_addr, fn_name = _fn_at(cs)
            entry = _ensure(fn_addr, fn_name)
            entry["score"] += weight
            entry["evidence"].append(
                f'references "{val[:50]}" (pattern: "{matched}")'
            )

    # ------------------------------------------------------------------ #
    # Signal 3: CMP-immediate loops                                        #
    # ------------------------------------------------------------------ #
    # Always scan current candidates; in deep mode also scan the most
    # complex functions (many basic blocks) even if not yet flagged.
    cands: set[int] = set(_scores.keys())
    if depth == "deep":
        for f in sorted(funcs, key=lambda x: x.get("nbbs", 0), reverse=True)[:8]:
            cands.add(f.get("offset", 0))
    cands.discard(0)

    for fn_addr in cands:
        fn_name = func_name_map.get(fn_addr, f"sub_0x{fn_addr:x}")
        try:
            pdf_raw = r2.cmdj(f"pdfj @ 0x{fn_addr:x}")
        except Exception:
            continue
        if not isinstance(pdf_raw, dict):
            continue

        imm_chars: list[int] = []
        for op in pdf_raw.get("ops", []):
            dis: str = op.get("disasm", "") or ""
            m = re.search(r'\bcmp\b[^,]+,\s*(0x[0-9a-fA-F]{1,4}|\b\d{2,3}\b)', dis)
            if m:
                try:
                    imm = int(m.group(1), 0)
                    if 0x20 <= imm <= 0x7e:
                        imm_chars.append(imm)
                except ValueError:
                    pass

        if len(imm_chars) < 2:
            continue

        unique = sorted(set(imm_chars))
        chars_str = "".join(chr(v) for v in unique)
        entry = _ensure(fn_addr, fn_name)
        entry["score"] += min(len(unique) * 0.4, 3.0)
        entry["evidence"].append(
            f"{len(unique)} ASCII immediate(s) in cmp instructions: "
            f"{', '.join(hex(v) for v in unique[:16])} → \"{chars_str[:16]}\""
        )
        entry["cmp_targets"].extend(unique)

    # ------------------------------------------------------------------ #
    # Emit findings                                                         #
    # ------------------------------------------------------------------ #
    if not _scores:
        return

    ranked = sorted(
        _scores.items(), key=lambda kv: kv[1]["score"], reverse=True
    )

    # Summary: top-5 ranked candidates
    summary = [
        f"Validation candidates ({len(ranked)} function(s) flagged):",
        "",
    ]
    for i, (addr, info) in enumerate(ranked[:5]):
        summary.append(f"  #{i+1}  {info['name']}  @ 0x{addr:08x}  score={info['score']:.1f}")
        for ev in info["evidence"][:2]:
            summary.append(f"       ↳ {ev}")

    findings.append(analyzer._finding(
        path,
        f"Validation fingerprint — {len(ranked)} candidate(s)",
        "\n".join(summary),
        severity="HIGH",
        confidence=min(0.55 + ranked[0][1]["score"] * 0.04, 0.92),
    ))

    # Detail: top candidate only
    top_addr, top = ranked[0]
    detail: list[str] = [
        f"Function:  {top['name']}  @ 0x{top_addr:08x}",
        f"Score:     {top['score']:.1f}  ({len(top['evidence'])} signal(s))",
        "",
        "Evidence:",
    ]
    for ev in top["evidence"]:
        detail.append(f"  • {ev}")

    if top["cmp_targets"]:
        unique_tgts = sorted(set(top["cmp_targets"]))
        chars_str = "".join(chr(v) for v in unique_tgts)
        detail += [
            "",
            "Comparison targets (printable ASCII from cmp instructions):",
            f"  Hex:   {' '.join(hex(v) for v in unique_tgts[:24])}",
            f"  Chars: \"{chars_str[:24]}\"",
            "  These may be the expected flag bytes compared in sequence.",
        ]

    if top["call_sites"]:
        detail += ["", "GDB breakpoints:"]
        for cs in top["call_sites"][:5]:
            detail.append(f"  break *0x{cs:x}")
        detail += [
            "",
            "After hitting breakpoint (x86-64 SysV ABI):",
            "  p (char *)$rdi     # first string argument",
            "  p (char *)$rsi     # second argument — often the target string",
            "  x/32bx $rdi        # raw bytes of arg1",
        ]

    detail += [
        "",
        "pwntools template:",
        "  from pwn import *",
        f"  p = process(['./{Path(path).name}'])",
        "  p.sendline(b'AAAA')  # replace with your test input",
        "  print(p.recvall(timeout=2))",
    ]

    findings.append(analyzer._finding(
        path,
        f"Top validation candidate: {top['name']}",
        "\n".join(detail),
        severity="HIGH",
        confidence=min(0.65 + top["score"] * 0.03, 0.95),
    ))


# ---------------------------------------------------------------------------
# Step 10 – Anti-debugging detection
# ---------------------------------------------------------------------------

def _step10_antidebug_detection(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    data: bytes,
    imports_raw: list,
    findings: List[Finding],
) -> None:
    """Step 10 – Detect anti-debugging techniques via three signals.

    Signal 1 — Import scan:
        Checks the import table for well-known anti-debug functions (ptrace,
        IsDebuggerPresent, NtQueryInformationProcess, etc.).  Each hit also
        resolves xrefs so the call-site address appears in the finding.

    Signal 2 — String scan:
        Searches the binary's string table (izj) and raw bytes for patterns
        that indicate specific anti-debug checks: /proc/self/status,
        TracerPid, /proc/self/stat, LINES (strace artifact), etc.

    Signal 3 — Opcode scan:
        Searches raw binary bytes for characteristic opcodes that are used
        only in anti-debug contexts: RDTSC (0F 31), CPUID (0F A2),
        INT3 self-trap (CC).

    Each detected technique emits a dedicated finding that includes:
      - A plain-English description of what the technique does
      - Ready-to-use bypass instructions (GDB commands / patch hints)
      - The location (import PLT address, string vaddr, or file offset)
    """

    def _emit(name: str, desc: str, severity: str,
               bypass: list[str], location: str) -> None:
        detail_lines = [
            f"Technique: {name}",
            f"Location:  {location}",
            "",
            "What it does:",
            f"  {desc}",
            "",
            "How to bypass:",
        ]
        for line in bypass:
            detail_lines.append(f"  {line}")
        findings.append(analyzer._finding(
            path,
            f"Anti-debug: {name}",
            "\n".join(detail_lines),
            severity=severity,
            confidence=0.85,
        ))

    seen: set[str] = set()   # deduplicate by display name

    # ------------------------------------------------------------------ #
    # Signal 1: Import scan                                                #
    # ------------------------------------------------------------------ #
    for imp in imports_raw:
        raw_name: str = imp.get("name", "").split("@")[0].lstrip("_")
        entry = _ANTIDEBUG_IMPORT_DB.get(raw_name)
        if entry is None:
            continue
        name, desc, severity, bypass = entry
        if name in seen:
            continue
        seen.add(name)

        plt: int = imp.get("plt", imp.get("vaddr", 0)) or 0
        call_sites: list[str] = []
        if plt and r2 is not None:
            try:
                xrefs = r2.cmdj(f"axtj @ 0x{plt:x}") or []
                call_sites = [f"0x{x.get('from', 0):x}" for x in xrefs[:6] if x.get("from")]
            except Exception:
                pass

        loc_parts = [f"import PLT 0x{plt:x}"] if plt else ["(PLT unknown)"]
        if call_sites:
            loc_parts.append("called from: " + ", ".join(call_sites))
        _emit(name, desc, severity, bypass, "  ".join(loc_parts))

    # ------------------------------------------------------------------ #
    # Signal 2: String scan                                                #
    # ------------------------------------------------------------------ #
    str_vals: set[str] = set()
    if r2 is not None:
        try:
            for sobj in (r2.cmdj("izj") or []):
                val = sobj.get("string", "")
                if val:
                    str_vals.add(val)
        except Exception:
            pass

    for pat, name, desc, severity, bypass in _ANTIDEBUG_STRING_DB:
        if name in seen:
            continue
        # Check izj strings first
        matched_str = next((s for s in str_vals if pat in s), None)
        if matched_str:
            seen.add(name)
            _emit(name, desc, severity, bypass,
                  f'string table: "{matched_str[:60]}"')
            continue
        # Fall back to raw binary scan
        pat_bytes = pat.encode("utf-8")
        off = data.find(pat_bytes)
        if off != -1:
            seen.add(name)
            _emit(name, desc, severity, bypass,
                  f"raw binary offset 0x{off:x}")

    # ------------------------------------------------------------------ #
    # Signal 3: Opcode scan (raw bytes)                                    #
    # ------------------------------------------------------------------ #
    for opcode, name, desc, severity, bypass in _ANTIDEBUG_INSN_DB:
        if name in seen:
            continue
        off = data.find(opcode)
        if off == -1:
            continue
        # Quick sanity-check: skip hits in the first 0x200 bytes (DOS/ELF headers)
        if off < 0x200:
            off = data.find(opcode, 0x200)
        if off == -1:
            continue
        seen.add(name)
        count = data.count(opcode)
        _emit(name, desc, severity, bypass,
              f"opcode {opcode.hex().upper()} at file offset 0x{off:x} "
              f"({count} occurrence(s))")


# ---------------------------------------------------------------------------
# Step 11 – XOR decryption loop detection
# ---------------------------------------------------------------------------

# XOR keys to skip — these are too common as coincidental bit-flips
# and produce too many false positives on normal code.
_XOR_KEY_BLACKLIST: frozenset[int] = frozenset({0x00, 0x20, 0xff})

# Minimum decoded-string length to surface as a finding
_XOR_MIN_PRINTABLE = 6

# Window (in ops) around a detected xor to look for a loop-closing branch
_XOR_LOOP_WINDOW = 20


def _step11_xor_loop_decrypt(
    r2,
    analyzer: "DisassemblyAnalyzer",
    path: str,
    depth: str,
    funcs: list,
    findings: List[Finding],
) -> None:
    """Step 11 – Detect XOR string-decryption loops and decrypt in-place.

    Algorithm
    ---------
    For each function (limited by depth), fetch the per-op disassembly via
    ``pdfj``.  Slide a window over the ops looking for:

    1. An ``xor`` instruction where one operand is a non-trivial immediate
       (0x01–0xfe, excluding 0x20 and 0xff which are too common).
    2. Within ±WINDOW ops, a backward branch (``jnz`` / ``jne`` / ``loop``
       whose target address is ≤ the xor instruction's address).

    When both conditions are met the function is classified as containing an
    XOR decryption loop.

    Key extraction
    ~~~~~~~~~~~~~~
    The key is the immediate value from the ``xor`` instruction.
    Multi-byte keys: if several different xor immediates appear in the same
    loop window they are collected in order to form a repeating key.

    Buffer extraction
    ~~~~~~~~~~~~~~~~~
    We look backward from the xor for a ``lea`` or ``mov … [rip+…]``
    instruction to find the buffer's virtual address, then read the raw
    bytes with ``r2.cmd("p8 N @ addr")``.  If no length can be inferred
    from a preceding ``mov reg, imm`` we default to 256 bytes and trim to
    the first null byte.

    Output
    ~~~~~~
    Each detected loop emits a HIGH-severity finding with:
    - The XOR key (hex)
    - The buffer address (if found)
    - The decrypted string (if printable)
    - A GDB command to inspect the buffer live
    """
    func_limit = 10 if depth == "fast" else 30

    seen_keys: set[tuple] = set()   # (fn_addr, key_tuple) — avoid duplicate findings

    for func in funcs[:func_limit]:
        fn_addr: int = func.get("offset", 0) or 0
        fn_name: str = func.get("name", f"sub_0x{fn_addr:x}")
        if not fn_addr:
            continue

        try:
            pdf_raw = r2.cmdj(f"pdfj @ 0x{fn_addr:x}")
        except Exception:
            continue
        if not isinstance(pdf_raw, dict):
            continue

        ops: list = pdf_raw.get("ops", [])
        if not ops:
            continue

        for i, op in enumerate(ops):
            dis: str = op.get("disasm", "") or ""

            # ---------------------------------------------------------------- #
            # Detect: xor with an immediate operand                             #
            # Patterns covered:                                                 #
            #   xor byte [rdi], 0x42     (memory target, direct key)           #
            #   xor eax, 0x42            (register XOR before store)           #
            # ---------------------------------------------------------------- #
            m_key = re.search(
                r'\bxor\b[^,]+,\s*(0x[0-9a-fA-F]{1,4}|\b(?!0\b)\d{1,3}\b)',
                dis,
            )
            if not m_key:
                continue

            try:
                key_byte = int(m_key.group(1), 0)
            except ValueError:
                continue

            if key_byte in _XOR_KEY_BLACKLIST or not (0x01 <= key_byte <= 0xfe):
                continue

            # ---------------------------------------------------------------- #
            # Confirm: backward branch within the window                        #
            # ---------------------------------------------------------------- #
            window_start = max(0, i - _XOR_LOOP_WINDOW)
            window_end   = min(len(ops), i + _XOR_LOOP_WINDOW)
            window_ops   = ops[window_start:window_end]

            xor_addr: int = op.get("offset", 0) or 0
            has_loop_branch = False
            for wop in window_ops:
                wdis: str = wop.get("disasm", "") or ""
                if not re.search(r'\b(jnz|jne|loop|jb|jl)\b', wdis):
                    continue
                jump_target = wop.get("jump", 0) or 0
                if jump_target and jump_target <= (xor_addr or (wop.get("offset", 0))):
                    has_loop_branch = True
                    break

            if not has_loop_branch:
                continue

            # ---------------------------------------------------------------- #
            # Collect multi-byte key: gather all distinct xor immediates        #
            # in the same loop window                                            #
            # ---------------------------------------------------------------- #
            key_bytes: list[int] = [key_byte]
            for wop in window_ops:
                wdis = wop.get("disasm", "") or ""
                mx = re.search(
                    r'\bxor\b[^,]+,\s*(0x[0-9a-fA-F]{1,4}|\b(?!0\b)\d{1,3}\b)',
                    wdis,
                )
                if mx:
                    try:
                        kb = int(mx.group(1), 0)
                        if kb not in _XOR_KEY_BLACKLIST and kb != key_byte:
                            key_bytes.append(kb)
                    except ValueError:
                        pass
            # Deduplicate while preserving order
            seen_kb: set[int] = set()
            key_bytes = [k for k in key_bytes if not (k in seen_kb or seen_kb.add(k))]

            key_tuple = tuple(key_bytes)
            dedup_key = (fn_addr, key_tuple)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            # ---------------------------------------------------------------- #
            # Find buffer VA: scan backward for lea or mov with an address      #
            # ---------------------------------------------------------------- #
            buf_va: int = 0
            buf_len: int = 256  # default; refined below
            for prev_op in reversed(ops[:i]):
                prev_dis: str = prev_op.get("disasm", "") or ""
                # lea rdi, [0x402000] or lea rdi, [rip+0x1234]
                m_lea = re.search(r'\blea\b\s+\w+,\s*\[([^\]]+)\]', prev_dis)
                if m_lea:
                    inner = m_lea.group(1).strip()
                    # Try to parse a pure hex/decimal address
                    m_addr = re.search(r'0x([0-9a-fA-F]+)', inner)
                    if m_addr:
                        buf_va = int(m_addr.group(1), 16)
                        break
                # mov reg, imm  (possible length)
                m_len = re.search(r'\bmov\b\s+\w+,\s*(0x[0-9a-fA-F]+|\d+)', prev_dis)
                if m_len and not buf_va:
                    try:
                        candidate = int(m_len.group(1), 0)
                        if 8 <= candidate <= 4096:
                            buf_len = candidate
                    except ValueError:
                        pass

            # ---------------------------------------------------------------- #
            # Read and decrypt the buffer                                        #
            # ---------------------------------------------------------------- #
            decrypted = ""
            if buf_va:
                try:
                    hex_str = (r2.cmd(f"p8 {buf_len} @ 0x{buf_va:x}") or "").strip()
                    if hex_str and len(hex_str) == buf_len * 2:
                        raw = bytes.fromhex(hex_str)
                        key_len = len(key_bytes)
                        dec = bytes(b ^ key_bytes[j % key_len] for j, b in enumerate(raw))
                        # Trim to first null byte
                        null_pos = dec.find(b"\x00")
                        if null_pos != -1:
                            dec = dec[:null_pos]
                        if (
                            len(dec) >= _XOR_MIN_PRINTABLE
                            and all(0x20 <= b <= 0x7e or b == 0x09 for b in dec)
                        ):
                            decrypted = dec.decode("ascii", errors="replace")
                except Exception:
                    pass

            # ---------------------------------------------------------------- #
            # Emit finding                                                       #
            # ---------------------------------------------------------------- #
            key_hex = (
                hex(key_bytes[0]) if len(key_bytes) == 1
                else "[" + ", ".join(hex(k) for k in key_bytes) + "]"
            )
            detail_lines = [
                f"Function:  {fn_name}  @ 0x{fn_addr:08x}",
                f"XOR key:   {key_hex}",
            ]
            if buf_va:
                detail_lines.append(f"Buffer VA: 0x{buf_va:08x}  (length ~{buf_len} bytes)")
            if decrypted:
                detail_lines += [
                    "",
                    f"Decrypted string: \"{decrypted[:120]}\"",
                ]
            detail_lines += [
                "",
                "Verify at runtime:",
                f"  GDB: break *0x{fn_addr:x}",
                f"       x/s $rdi   # inspect the buffer pointer",
            ]
            if buf_va:
                detail_lines.append(
                    f"  GDB: x/{buf_len}bx 0x{buf_va:x}   # raw encrypted bytes"
                )

            confidence = 0.80 if decrypted else 0.65
            findings.append(analyzer._finding(
                path,
                f"XOR decryption loop: {fn_name} (key={key_hex})",
                "\n".join(detail_lines),
                severity="HIGH",
                confidence=confidence,
                flag_match=bool(decrypted and re.search(r'flag\{', decrypted, re.IGNORECASE)),
            ))


# ---------------------------------------------------------------------------
# r2pipe primary engine
# ---------------------------------------------------------------------------

def _r2_analyze(
    analyzer: "DisassemblyAnalyzer",
    path: str,
    data: bytes,
    depth: str,
    ai_client: Optional[AIClient],
) -> List[Finding]:
    """Full r2pipe-based analysis: symbols, relocations, GOT, CFG, disassembly.

    Opens the binary with ``r2pipe.open(path, flags=["-2", "-A"])`` so that
    radare2 suppresses stderr (-2) and runs a full auto-analysis on open (-A,
    equivalent to ``aaa``).  The session is always closed in a ``finally``
    block to prevent zombie r2 processes.
    """
    import r2pipe  # noqa: F401 - ImportError propagates to caller for fallback

    findings: List[Finding] = []
    r2 = None
    try:
        # -2: suppress stderr   -A: run aaa (full analysis) on open
        r2 = r2pipe.open(path, flags=["-2", "-A"])

        # Detect whether this is a shared library by file name
        p = Path(path)
        is_so = p.suffix == ".so" or ".so." in p.name

        # ------------------------------------------------------------------ #
        # Step 2a – Imports (iij)                                              #
        # ------------------------------------------------------------------ #
        imports_raw: list = r2.cmdj("iij") or []
        dangerous_found: list[tuple[int, str]] = []
        import_rows: list[str] = []

        for imp in imports_raw:
            name: str = imp.get("name", "")
            plt: int = imp.get("plt", imp.get("vaddr", 0)) or 0
            # Strip leading underscores and '@plt' suffix for matching
            base_name = name.split("@")[0].lstrip("_")
            import_rows.append(f"  0x{plt:08x}  {name}")
            if base_name in _DANGEROUS_IMPORTS:
                dangerous_found.append((plt, name))

        if import_rows:
            findings.append(analyzer._finding(
                path,
                f"Imports ({len(import_rows)} found)",
                "\n".join(import_rows),
                severity="INFO",
                confidence=0.7,
            ))

        for plt_addr, imp_name in dangerous_found:
            findings.append(analyzer._finding(
                path,
                f"Dangerous import: {imp_name}",
                f"PLT address 0x{plt_addr:08x} — commonly exploited in CTF challenges",
                severity="HIGH",
                offset=plt_addr,
                confidence=0.85,
            ))

        # ------------------------------------------------------------------ #
        # Step 2b – Exports (iEj)                                              #
        # ------------------------------------------------------------------ #
        # r2 command: iEj = exports as JSON.  For .so files this is the
        # primary entry-point list (all publicly visible symbols).
        exports_raw: list = r2.cmdj("iEj") or []

        for exp in exports_raw:
            name: str = exp.get("name", "")
            vaddr: int = exp.get("vaddr", 0) or 0
            real_name: str = exp.get("realname", name)
            findings.append(analyzer._finding(
                path,
                f"Export: {name}",
                f"Address 0x{vaddr:08x}  (demangled: {real_name})",
                severity="MEDIUM" if is_so else "INFO",
                offset=vaddr,
                confidence=0.75,
            ))

        # ------------------------------------------------------------------ #
        # Step 2c – Relocations (irj)                                          #
        # ------------------------------------------------------------------ #
        relocs_raw: list = r2.cmdj("irj") or []

        unresolved = [r for r in relocs_raw if not r.get("name")]
        if unresolved:
            reloc_lines = [
                f"  0x{r.get('vaddr', 0):08x}  type={r.get('type', '?')}"
                for r in unresolved[:50]
            ]
            findings.append(analyzer._finding(
                path,
                f"Unresolved relocations ({len(unresolved)})",
                "\n".join(reloc_lines),
                severity="INFO",
                confidence=0.6,
            ))

        # ------------------------------------------------------------------ #
        # Step 2d – GOT entries                                                #
        # Extract GOT entries from relocation table: any relocation whose     #
        # type contains "GOT" is a GOT slot.                                  #
        # ------------------------------------------------------------------ #
        got_entries = [
            r for r in relocs_raw
            if "GOT" in r.get("type", "").upper()
        ]
        if got_entries:
            got_lines = [
                f"  0x{r.get('vaddr', 0):08x}  {r.get('name', '<unnamed>')}"
                for r in got_entries[:50]
            ]
            findings.append(analyzer._finding(
                path,
                f"GOT entries ({len(got_entries)})",
                "\n".join(got_lines),
                severity="INFO",
                confidence=0.65,
            ))

        # ------------------------------------------------------------------ #
        # Step 2e – Consolidated Symbol Map (INFO, for AI consumption)         #
        # ------------------------------------------------------------------ #
        sym_lines: list[str] = ["=== IMPORTS ==="]
        sym_lines += import_rows or ["  (none)"]
        sym_lines.append("=== EXPORTS ===")
        sym_lines += [
            f"  0x{e.get('vaddr', 0):08x}  {e.get('name', '')}"
            for e in exports_raw
        ] or ["  (none)"]
        sym_lines.append("=== RELOCATIONS ===")
        sym_lines += [
            f"  0x{r.get('vaddr', 0):08x}  "
            f"{r.get('name', '<unnamed>')}  type={r.get('type', '?')}"
            for r in relocs_raw[:50]
        ] or ["  (none)"]

        findings.append(analyzer._finding(
            path,
            "Symbol Map",
            "\n".join(sym_lines),
            severity="INFO",
            confidence=0.7,
        ))

        # ------------------------------------------------------------------ #
        # Step 3 – Function list (aflj) + per-function CFG (agfj)              #
        # ------------------------------------------------------------------ #
        funcs: list = r2.cmdj("aflj") or []

        if funcs:
            func_limit = 20 if depth == "fast" else len(funcs)
            cfg_lines: list[str] = []

            for func in funcs[:func_limit]:
                fname: str = func.get("name", "?")
                faddr: int = func.get("offset", 0) or 0
                cfg_raw = r2.cmdj(f"agfj @ 0x{faddr:x}") or []
                n_blocks = (
                    len(cfg_raw[0].get("blocks", []))
                    if cfg_raw and len(cfg_raw) > 0 else 0
                )
                cfg_lines.append(
                    f"  0x{faddr:08x}  {fname}  basic_blocks={n_blocks}"
                )

            findings.append(analyzer._finding(
                path,
                f"Function list ({len(funcs)} functions, "
                f"showing {min(func_limit, len(funcs))})",
                "\n".join(cfg_lines),
                severity="INFO",
                confidence=0.7,
            ))

        # ------------------------------------------------------------------ #
        # Step 4 – Decompilation (r2ghidra / pdf fallback)                  #
        # ------------------------------------------------------------------ #
        decompiled_funcs: list[dict] = []
        if funcs:
            decompiled_funcs = _step4_decompile(r2, analyzer, path, funcs, depth, findings)

        # ------------------------------------------------------------------ #
        # Step 5 – Crypto constant detection                                   #
        # ------------------------------------------------------------------ #
        detected_crypto = _step5_crypto_constants(analyzer, path, data, findings)

        # ------------------------------------------------------------------ #
        # Step 6 – Xref-mapped strings                                         #
        # ------------------------------------------------------------------ #
        xref_rows = _step6_xref_strings(r2, analyzer, path, depth, findings)

        # ------------------------------------------------------------------ #
        # Step 7 – .so-specific: constructor / DWARF / LD_PRELOAD             #
        # ------------------------------------------------------------------ #
        if is_so:
            _step7_so_specifics(r2, analyzer, path, data, findings)

        # ------------------------------------------------------------------ #
        # Step 9 – Validation function fingerprinting                          #
        # ------------------------------------------------------------------ #
        _step9_validation_fingerprint(
            r2, analyzer, path, depth, funcs, imports_raw, findings,
        )

        # ------------------------------------------------------------------ #
        # Step 10 – Anti-debugging detection                                   #
        # ------------------------------------------------------------------ #
        _step10_antidebug_detection(
            r2, analyzer, path, data, imports_raw, findings,
        )

        # ------------------------------------------------------------------ #
        # Step 11 – XOR decryption loop detection                              #
        # ------------------------------------------------------------------ #
        _step11_xor_loop_decrypt(
            r2, analyzer, path, depth, funcs, findings,
        )

        # ------------------------------------------------------------------ #
        # Entry-point disassembly for AI context                               #
        # ------------------------------------------------------------------ #
        entries_raw: list = r2.cmdj("iej") or []
        entry_addr: Optional[int] = None
        for entry in entries_raw:
            if entry.get("type") == "program" or not entry_addr:
                entry_addr = entry.get("vaddr")
                break

        if entry_addr is None and funcs:
            entry_addr = funcs[0].get("offset")

        asm_text = ""
        if entry_addr is not None:
            n_insns = 50 if depth == "fast" else 200
            disasm = r2.cmd(f"pd {n_insns} @ 0x{entry_addr:x}") or ""
            asm_text = disasm.strip()
            if asm_text:
                findings.append(analyzer._finding(
                    path,
                    f"Disassembly at entry 0x{entry_addr:08x}",
                    asm_text[:3000],
                    severity="INFO",
                    offset=entry_addr,
                    confidence=0.7,
                ))

        if depth == "deep" and ai_client and ai_client.available and asm_text:
            summary = ai_client.explain_disassembly(asm_text)
            if summary:
                findings.append(analyzer._finding(
                    path,
                    "AI disassembly summary",
                    summary,
                    severity="MEDIUM",
                    offset=entry_addr if entry_addr is not None else -1,
                    confidence=0.65,
                ))

        # ------------------------------------------------------------------ #
        # Step 8 – Structured AI binary analysis payload                       #
        # Sends a rich structured context to Claude — high-complexity          #
        # function pseudocode, flagged imports, detected crypto primitives,    #
        # and xref-mapped strings — to produce an actionable CTF attack plan.  #
        #                                                                      #
        # The depth guard is enforced HERE inside _r2_analyze() rather than   #
        # at the call site so that fast vs deep divergence over time cannot    #
        # silently disable this step.                                          #
        # ------------------------------------------------------------------ #
        if depth == "deep" and ai_client and ai_client.available:
            analysis = ai_client.analyze_binary(
                file_path=path,
                high_complexity_functions=decompiled_funcs,
                flagged_imports=[name for _, name in dangerous_found],
                crypto_constants=detected_crypto,
                xref_strings=xref_rows,
            )
            if analysis:
                findings.append(analyzer._finding(
                    path,
                    "AI binary analysis (structured)",
                    analysis,
                    severity="HIGH",
                    offset=entry_addr if entry_addr is not None else -1,
                    confidence=0.75,
                ))

    finally:
        # Always close the r2 session to prevent zombie r2 processes
        if r2 is not None:
            try:
                r2.quit()
            except Exception:
                pass

    return findings


# ---------------------------------------------------------------------------
# Analyzer class
# ---------------------------------------------------------------------------

class DisassemblyAnalyzer(Analyzer):
    def analyze(
        self,
        path: str,
        flag_pattern: re.Pattern,
        depth: str,
        ai_client: Optional[AIClient],
        **_kw,
    ) -> List[Finding]:
        findings: List[Finding] = []

        try:
            data = Path(path).read_bytes()
        except Exception as exc:
            return [self._finding(path, f"Read error: {exc}", "", confidence=0.1)]

        if not _is_supported_binary(data):
            return [self._finding(
                path,
                "Disassembly skipped: unrecognized binary format",
                "",
                severity="INFO",
                confidence=0.1,
            )]

        # ------------------------------------------------------------------ #
        # Primary engine: r2pipe                                               #
        # ------------------------------------------------------------------ #
        try:
            import r2pipe  # noqa: F401
            return _r2_analyze(self, path, data, depth, ai_client)
        except ImportError:
            findings.append(self._finding(
                path,
                "r2pipe not found — using linear disassembly fallback; "
                "install radare2 for full analysis",
                "",
                severity="INFO",
                confidence=0.3,
            ))

        # ------------------------------------------------------------------ #
        # Fallback engine: Capstone linear disassembly                         #
        # ------------------------------------------------------------------ #
        try:
            import capstone  # noqa: F401
        except ImportError:
            return findings + [self._finding(
                path,
                "Disassembly skipped: capstone not installed",
                "",
                severity="INFO",
                confidence=0.1,
            )]

        return _capstone_fallback(self, path, data, depth, ai_client, findings)
