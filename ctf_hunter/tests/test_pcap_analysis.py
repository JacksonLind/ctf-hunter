"""
tests/test_pcap_analysis.py — PCAP analyzer: HTTP, credentials, DNS tunneling,
file carving, ICMP covert channel, USB HID keyboard decoding.

All tests use mock scapy packet objects — no real PCAP file or scapy
installation required.  Scapy is patched at the method level.

Groups:
  A (a1–a5):  HTTP extraction (requests, Basic Auth, form POST passwords)
  B (b6–b10): DNS covert channel (b64, b32, hex, raw, MEDIUM suspect)
  C (c11–c15): ICMP covert channel (raw, b64, flag match, multi-packet, MEDIUM)
  D (d16–d20): USB HID keyboard decoding (letters, shift, backspace, flag, empty)
  E (e21–e25): File carving + credential + payload flag scan
"""
from __future__ import annotations

import base64
import os
import re
import sys
import struct
from unittest.mock import MagicMock, patch

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import pytest
from analyzers.pcap import PcapAnalyzer

FLAG_RE = re.compile(r"flag\{[^}]+\}", re.IGNORECASE)
_ANA = PcapAnalyzer()
_PATH = "/tmp/dummy.pcap"


# ---------------------------------------------------------------------------
# Mock packet helpers
# ---------------------------------------------------------------------------

def _pkt(layers: dict) -> MagicMock:
    """Build a mock scapy-like packet.

    layers: {"IP": {"src": "1.2.3.4", "dst": "5.6.7.8"},
             "TCP": {"sport": 1234, "dport": 80},
             "Raw": {"load": b"..."}}
    """
    pkt = MagicMock()

    def _haslayer(name):
        return name in layers or name.lower() in {k.lower() for k in layers}

    pkt.haslayer.side_effect = _haslayer

    # Build layer mocks keyed by string name
    layer_mocks = {}
    for ln, fields in layers.items():
        lm = MagicMock()
        for k, v in fields.items():
            setattr(lm, k, v)
        layer_mocks[ln] = lm
        setattr(pkt, ln, lm)

    def _gi(k):
        n = _layer_name(k)
        return layer_mocks.get(n, MagicMock())

    pkt.__getitem__.side_effect = _gi

    return pkt


def _stream(data: bytes) -> dict:
    """Return a single-stream dict for _extract_http / _sniff_credentials tests."""
    return {("1.2.3.4", 1234, "5.6.7.8", 80): data}


# ---------------------------------------------------------------------------
# Group A — HTTP extraction
# ---------------------------------------------------------------------------

def test_a1_http_get_request_detected():
    """GET request path extracted from TCP stream."""
    stream_data = b"GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n"
    findings = _ANA._extract_http(_PATH, _stream(stream_data), FLAG_RE)
    titles = [f.title for f in findings]
    assert any("GET" in t and "/secret" in t for t in titles)


def test_a2_http_post_request_detected():
    """POST request detected in TCP stream."""
    stream_data = b"POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&pass=1234"
    findings = _ANA._extract_http(_PATH, _stream(stream_data), FLAG_RE)
    assert any("POST" in f.title for f in findings)


def test_a3_flag_in_http_body_sets_flag_match():
    """Flag pattern in HTTP body → HIGH finding with flag_match=True."""
    stream_data = b"GET / HTTP/1.1\r\n\r\nHere is your flag{found_in_http}\n"
    findings = _ANA._extract_http(_PATH, _stream(stream_data), FLAG_RE)
    flag_hits = [f for f in findings if f.flag_match]
    assert flag_hits, "flag in HTTP body must set flag_match=True"
    assert flag_hits[0].severity == "HIGH"


def test_a4_basic_auth_decoded():
    """HTTP Basic Auth header decoded and emitted as HIGH finding."""
    creds = base64.b64encode(b"admin:flag{basic_auth_crack}").decode()
    stream_data = f"GET / HTTP/1.1\r\nAuthorization: Basic {creds}\r\n\r\n".encode()
    findings = _ANA._sniff_credentials(_PATH, _stream(stream_data), FLAG_RE)
    assert findings
    assert findings[0].severity == "HIGH"
    assert "admin" in findings[0].detail or "flag{" in findings[0].detail


def test_a5_http_form_password_detected():
    """POST body password= field detected."""
    stream_data = b"POST /login HTTP/1.1\r\n\r\nusername=bob&password=s3cr3t"
    findings = _ANA._sniff_credentials(_PATH, _stream(stream_data), FLAG_RE)
    assert any("password" in f.title.lower() for f in findings)


# ---------------------------------------------------------------------------
# Group B — DNS covert channel
# ---------------------------------------------------------------------------

def _layer_name(k) -> str:
    """Return string name for a scapy layer class or plain string key."""
    return k if isinstance(k, str) else getattr(k, "__name__", str(k))


def _dns_pkt(qname: str, src: str = "10.0.0.1") -> MagicMock:
    """Build a mock DNS query packet."""
    pkt = MagicMock()

    def _hl(name):
        n = _layer_name(name)
        return n in ("UDP", "DNSQR")
    pkt.haslayer.side_effect = _hl

    udp = MagicMock()
    udp.dport = 53
    udp.sport = 12345

    dnsqr = MagicMock()
    dnsqr.qname = qname.encode() + b"."

    def _gi(k):
        n = _layer_name(k)
        return {"UDP": udp, "DNSQR": dnsqr}.get(n, udp)  # default to udp so dport=53
    pkt.__getitem__.side_effect = _gi
    return pkt


def _dns_packets(labels: list[str], base: str = "evil.com") -> list:
    """Create a list of DNS query packets for the given subdomain labels."""
    return [_dns_pkt(f"{label}.{base}") for label in labels]


def test_b6_dns_base64_decoded():
    """Concatenated subdomain labels decoded as Base64."""
    plaintext = "flag{dns_b64_tunnel}"
    encoded = base64.b64encode(plaintext.encode()).decode()
    # Split into chunks of 10 chars
    chunks = [encoded[i:i+10] for i in range(0, len(encoded), 10)]
    packets = _dns_packets(chunks)

    with patch.object(_ANA, "_extract_dns_qname",
                      side_effect=[f"{c}.evil.com." for c in chunks]):
        findings = _ANA._detect_dns_covert_channel(_PATH, packets, FLAG_RE)

    flag_hits = [f for f in findings if f.flag_match]
    assert flag_hits, "Base64 DNS tunnel must decode to flag"


def test_b7_dns_hex_decoded():
    """Concatenated subdomain labels decoded as hex."""
    plaintext = "flag{dns_hex}"
    hex_str = plaintext.encode().hex()
    chunks = [hex_str[i:i+8] for i in range(0, len(hex_str), 8)]
    packets = _dns_packets(chunks)

    with patch.object(_ANA, "_extract_dns_qname",
                      side_effect=[f"{c}.tunnel.net." for c in chunks]):
        findings = _ANA._detect_dns_covert_channel(_PATH, packets, FLAG_RE)

    decoded_hits = [f for f in findings if "hex" in f.title.lower() or f.flag_match]
    assert decoded_hits or any(f.severity == "HIGH" for f in findings)


def test_b8_dns_raw_ascii_detected():
    """Labels that are already printable ASCII are reported as Raw ASCII."""
    chunks = ["flag", "{raw", "_dns", "_tun", "nel}"]
    packets = _dns_packets(chunks)

    with patch.object(_ANA, "_extract_dns_qname",
                      side_effect=[f"{c}.covert.io." for c in chunks]):
        findings = _ANA._detect_dns_covert_channel(_PATH, packets, FLAG_RE)

    assert any(f.severity == "HIGH" for f in findings)


def test_b9_dns_medium_when_undecodable():
    """≥ 3 queries but undecodable payload → MEDIUM suspicion finding."""
    chunks = ["xQz9", "mR1p", "nK3w", "bY2v"]   # random non-b64/b32/hex
    packets = _dns_packets(chunks)

    # Force _try_b64decode/_try_b32decode/_try_hexdecode to all return None
    with patch.object(_ANA, "_extract_dns_qname",
                      side_effect=[f"{c}.suspect.org." for c in chunks]), \
         patch.object(PcapAnalyzer, "_try_b64decode", return_value=None), \
         patch.object(PcapAnalyzer, "_try_b32decode", return_value=None), \
         patch.object(PcapAnalyzer, "_try_hexdecode", return_value=None), \
         patch.object(PcapAnalyzer, "_is_printable_ascii", return_value=False):
        findings = _ANA._detect_dns_covert_channel(_PATH, packets, FLAG_RE)

    medium_hits = [f for f in findings if f.severity == "MEDIUM"]
    assert medium_hits, "undecodable ≥3 DNS queries must produce MEDIUM finding"


def test_b10_few_queries_not_flagged_as_covert():
    """< 3 queries to the same domain produce no MEDIUM suspicion finding."""
    # Use 2 queries — below the ≥3 MEDIUM threshold
    chunks = ["aGVsbG8", "d29ybGQ"]   # base64 fragments; only 2 queries
    packets = _dns_packets(chunks, base="legit.com")

    with patch.object(_ANA, "_extract_dns_qname",
                      side_effect=[f"{c}.legit.com." for c in chunks]):
        findings = _ANA._detect_dns_covert_channel(_PATH, packets, FLAG_RE)

    # Must not emit a MEDIUM "suspected" finding (only 2 queries)
    medium_suspected = [
        f for f in findings
        if f.severity == "MEDIUM" and "suspected" in f.title.lower()
    ]
    assert not medium_suspected


# ---------------------------------------------------------------------------
# Group C — ICMP covert channel
# ---------------------------------------------------------------------------

def _icmp_pkt(payload: bytes, src: str = "10.0.0.1", dst: str = "10.0.0.2",
              icmp_type: int = 8) -> MagicMock:
    """Build a mock ICMP echo packet."""
    pkt = MagicMock()

    def _hl(name):
        n = _layer_name(name)
        return n in ("ICMP", "IP", "Raw")
    pkt.haslayer.side_effect = _hl

    icmp = MagicMock()
    icmp.type = icmp_type
    icmp.payload = MagicMock()
    icmp.payload.__bytes__ = lambda self: payload

    ip = MagicMock()
    ip.src = src
    ip.dst = dst

    raw = MagicMock()
    raw.load = payload

    def _gi(k):
        n = _layer_name(k)
        return {"ICMP": icmp, "IP": ip, "Raw": raw}.get(n, MagicMock())
    pkt.__getitem__.side_effect = _gi

    return pkt


def test_c11_icmp_raw_ascii_payload_detected():
    """Printable ASCII in ICMP payloads emits a HIGH finding."""
    payload = b"flag{icmp_raw_payload}"
    findings = _ANA._detect_icmp_covert_channel(_PATH, [_icmp_pkt(payload)], FLAG_RE)
    assert any(f.flag_match for f in findings)


def test_c12_icmp_base64_payload_decoded():
    """Base64-encoded payload decoded from concatenated ICMP payloads."""
    plaintext = "flag{icmp_b64}"
    encoded = base64.b64encode(plaintext.encode())
    # Split across two packets
    mid = len(encoded) // 2
    pkts = [
        _icmp_pkt(encoded[:mid]),
        _icmp_pkt(encoded[mid:]),
    ]
    findings = _ANA._detect_icmp_covert_channel(_PATH, pkts, FLAG_RE)
    flag_hits = [f for f in findings if f.flag_match]
    assert flag_hits, "ICMP Base64 channel must decode to flag"


def test_c13_icmp_flag_in_single_packet():
    """Direct flag in a single ICMP packet payload → flag_match=True."""
    findings = _ANA._detect_icmp_covert_channel(
        _PATH, [_icmp_pkt(b"CTF: flag{single_pkt_icmp}")], FLAG_RE,
    )
    assert any(f.flag_match for f in findings)


def test_c14_icmp_non_echo_type_ignored():
    """ICMP type 3 (destination unreachable) is not a covert channel."""
    findings = _ANA._detect_icmp_covert_channel(
        _PATH, [_icmp_pkt(b"flag{should_not_match}", icmp_type=3)], FLAG_RE,
    )
    assert not any(f.flag_match for f in findings)


def test_c15_icmp_medium_for_many_undecodable_packets():
    """≥ 4 ICMP packets with non-printable payload → MEDIUM suspicion."""
    pkts = [_icmp_pkt(bytes([0x80 + i, 0x90, 0xA0, 0xB0])) for i in range(5)]
    findings = _ANA._detect_icmp_covert_channel(_PATH, pkts, FLAG_RE)
    medium_hits = [f for f in findings if f.severity == "MEDIUM"]
    assert medium_hits, "non-printable ICMP bulk → MEDIUM suspicion"


# ---------------------------------------------------------------------------
# Group D — USB HID keyboard decoding
# ---------------------------------------------------------------------------

def _hid_report(modifier: int, *keycodes: int) -> bytes:
    """Build an 8-byte HID boot-protocol keyboard report."""
    codes = list(keycodes) + [0] * (6 - len(keycodes))
    return bytes([modifier, 0x00] + codes[:6])


def _hid_pkt(report: bytes) -> MagicMock:
    """Build a mock packet whose Raw layer is an 8-byte HID report."""
    pkt = MagicMock()
    pkt.haslayer.side_effect = lambda name: name == "Raw"
    raw = MagicMock()
    raw.load = report
    pkt.__getitem__.side_effect = lambda k: raw
    return pkt


def _hid_pkts(reports: list[bytes]) -> list:
    return [_hid_pkt(r) for r in reports]


def test_d16_hid_letters_decoded():
    """Basic letter keycodes (0x04–0x1D) decoded to lowercase text."""
    # "flag" = f(0x09), l(0x0F), a(0x04), g(0x0A)
    reports = [
        _hid_report(0x00, 0x09),  # f
        _hid_report(0x00, 0x0F),  # l
        _hid_report(0x00, 0x04),  # a
        _hid_report(0x00, 0x0A),  # g
    ]
    findings = _ANA._decode_usb_hid(_PATH, _hid_pkts(reports), FLAG_RE)
    assert findings
    assert "flag" in findings[0].detail or "flag" in findings[0].title.lower()


def test_d17_hid_shift_modifier_uppercases():
    """Left Shift modifier (0x02) causes uppercase letters."""
    # Shift + a = A (keycode 0x04, modifier 0x02)
    reports = [
        _hid_report(0x02, 0x04),  # A
        _hid_report(0x00, 0x08),  # e
        _hid_report(0x00, 0x0E),  # k
    ]
    findings = _ANA._decode_usb_hid(_PATH, _hid_pkts(reports), FLAG_RE)
    assert findings
    assert "A" in findings[0].detail or "Aek" in findings[0].detail


def test_d18_hid_backspace_erases_previous_char():
    """Backspace (0x2A) removes the preceding character from decoded text."""
    # Type "falg", backspace ×2, then "ag" → result "falag" ... actually:
    # f(09) a(04) l(0F) g(0A) BS(2A) BS(2A) l(0F) g(0A) → "falg" → erase lg → "fa" → "falg"...
    # Simpler: type "ab" + BS + "c" → "ac"
    reports = [
        _hid_report(0x00, 0x04),  # a
        _hid_report(0x00, 0x05),  # b
        _hid_report(0x00, 0x2A),  # backspace
        _hid_report(0x00, 0x06),  # c
    ]
    findings = _ANA._decode_usb_hid(_PATH, _hid_pkts(reports), FLAG_RE)
    assert findings
    assert "ac" in findings[0].detail


def test_d19_hid_flag_sets_flag_match():
    """Decoded text containing a flag pattern sets flag_match=True."""
    # flag{hid} = f(09) l(0F) a(04) g(0A) {(shift+2F) h(0B) i(0C) d(07) }(shift+30)
    reports = [
        _hid_report(0x00, 0x09),   # f
        _hid_report(0x00, 0x0F),   # l
        _hid_report(0x00, 0x04),   # a
        _hid_report(0x00, 0x0A),   # g
        _hid_report(0x02, 0x2F),   # { (Shift + [)
        _hid_report(0x00, 0x0B),   # h
        _hid_report(0x00, 0x0C),   # i
        _hid_report(0x00, 0x07),   # d
        _hid_report(0x02, 0x30),   # } (Shift + ])
    ]
    findings = _ANA._decode_usb_hid(_PATH, _hid_pkts(reports), FLAG_RE)
    flag_hits = [f for f in findings if f.flag_match]
    assert flag_hits, "decoded HID flag must set flag_match=True"


def test_d20_hid_no_reports_produces_no_findings():
    """Non-HID packets (wrong payload size or invalid byte 1) produce no findings."""
    # 7-byte payload — not a valid 8-byte HID report
    bad_pkt = MagicMock()
    bad_pkt.haslayer.side_effect = lambda name: name == "Raw"
    raw = MagicMock()
    raw.load = b"\x00" * 7
    bad_pkt.__getitem__.side_effect = lambda k: raw
    findings = _ANA._decode_usb_hid(_PATH, [bad_pkt], FLAG_RE)
    # Should be empty or only MEDIUM "no text decoded"
    high_hits = [f for f in findings if f.severity == "HIGH"]
    assert not high_hits


# ---------------------------------------------------------------------------
# Group E — File carving + credential + payload flag scan
# ---------------------------------------------------------------------------

def test_e21_png_file_carved_from_stream():
    """PNG magic bytes in a TCP stream emit a HIGH carving finding."""
    stream_data = b"\x00" * 32 + b"\x89PNG\r\n\x1a\n" + b"\x00" * 200
    findings = _ANA._carve_files(_PATH, {("1.1.1.1", 1234, "2.2.2.2", 80): stream_data}, FLAG_RE)
    assert findings
    assert any("PNG" in f.title for f in findings)


def test_e22_zip_file_carved_from_stream():
    """ZIP magic bytes (PK\\x03\\x04) in a TCP stream detected."""
    stream_data = b"junk" + b"PK\x03\x04" + b"\x00" * 100
    findings = _ANA._carve_files(_PATH, {("1.1.1.1", 5000, "2.2.2.2", 21): stream_data}, FLAG_RE)
    assert any("ZIP" in f.title for f in findings)


def test_e23_ftp_credentials_sniffed():
    """FTP USER/PASS commands extracted from TCP stream."""
    stream_data = b"220 FTP server ready\r\nUSER admin\r\nPASS flag{ftp_pass}\r\n"
    findings = _ANA._sniff_credentials(_PATH, _stream(stream_data), FLAG_RE)
    assert any("FTP" in f.title for f in findings)


def test_e24_flag_in_raw_payload_detected():
    """Flag pattern directly in a packet Raw payload → HIGH finding."""
    pkt = MagicMock()
    pkt.haslayer.side_effect = lambda name: _layer_name(name) == "Raw"
    raw_data = b"HTTP/1.1 200 OK\r\n\r\nflag{raw_payload_match}"
    raw = MagicMock()
    raw.load = raw_data
    pkt.__getitem__.side_effect = lambda k: raw   # any key → raw mock
    findings = _ANA._search_payloads(_PATH, [pkt], FLAG_RE)
    assert findings
    assert findings[0].flag_match


def test_e25_no_findings_for_clean_stream():
    """A clean HTTP stream with no flags, creds, or suspicious content is quiet."""
    stream_data = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n<html>Hello</html>"
    cred_findings = _ANA._sniff_credentials(_PATH, _stream(stream_data), FLAG_RE)
    http_findings = [f for f in _ANA._extract_http(_PATH, _stream(stream_data), FLAG_RE)
                     if f.flag_match]
    assert not cred_findings
    assert not http_findings
