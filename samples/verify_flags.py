#!/usr/bin/env python3
"""
verify_flags.py — sanity-check every flag file to confirm the flag is
recoverable using the same techniques CTF Hunter applies.
Run from the samples/ directory: python verify_flags.py
"""
import base64
import io
import json
import os
import struct
import wave
import zipfile
from urllib.parse import unquote

OUT = os.path.dirname(os.path.abspath(__file__))
passed = failed = 0


def check(label: str, ok: bool, note: str = "") -> None:
    global passed, failed
    status = "[PASS]" if ok else "[FAIL]"
    suffix = f"  ({note})" if note else ""
    print(f"  {status}  {label}{suffix}")
    if ok:
        passed += 1
    else:
        failed += 1


def read(name: str) -> bytes:
    return open(os.path.join(OUT, name), "rb").read()


def read_text(name: str) -> str:
    return read(name).decode().strip()


# ── helpers ──────────────────────────────────────────────────────────────────

def atbash(s: str) -> str:
    r = []
    for c in s:
        if "a" <= c <= "z":
            r.append(chr(ord("z") - (ord(c) - ord("a"))))
        elif "A" <= c <= "Z":
            r.append(chr(ord("Z") - (ord(c) - ord("A"))))
        else:
            r.append(c)
    return "".join(r)


def rot13(s: str) -> str:
    r = []
    for c in s:
        if "a" <= c <= "z":
            r.append(chr((ord(c) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= c <= "Z":
            r.append(chr((ord(c) - ord("A") + 13) % 26 + ord("A")))
        else:
            r.append(c)
    return "".join(r)


# ── tests ─────────────────────────────────────────────────────────────────────

print("=== 1. plain.txt ===")
check("contains flag", "flag{plaintext_is_too_easy}" in read_text("plain.txt"))

print("=== 2. b64.txt ===")
decoded = base64.b64decode(read_text("b64.txt")).decode()
check("b64 decodes to flag", "flag{base64_decoded_in_a_flash}" in decoded)

print("=== 3. hex.txt ===")
decoded = bytes.fromhex(read_text("hex.txt")).decode()
check("hex decodes to flag", "flag{hex_encoding_unmasked}" in decoded)

print("=== 4. rot13.txt ===")
decoded = rot13(read_text("rot13.txt"))
check("rot13 decodes to flag", "flag{rotation_is_not_encryption}" in decoded)

print("=== 5. double_b64.txt ===")
inner = base64.b64decode(read_text("double_b64.txt"))
decoded = base64.b64decode(inner).decode()
check("double b64 decodes to flag", "flag{double_wrapped_like_a_gift}" in decoded)

print("=== 6. b64_hex.txt ===")
b64_bytes = bytes.fromhex(read_text("b64_hex.txt"))
decoded = base64.b64decode(b64_bytes).decode()
check("b64_hex decodes to flag", "flag{chain_of_encodings_unravelled}" in decoded)

print("=== 7. reversed.txt ===")
decoded = read_text("reversed.txt")[::-1]
check("reversed decodes to flag", "flag{mirror_mirror_on_the_wall}" in decoded)

print("=== 8. atbash.txt ===")
decoded = atbash(read_text("atbash.txt"))
check("atbash decodes to flag", "flag{caesar_would_be_jealous}" in decoded)

print("=== 9. zip_plain.zip ===")
with zipfile.ZipFile(os.path.join(OUT, "zip_plain.zip")) as zf:
    content = zf.read("flag.txt").decode()
check("zip_plain contains flag", "flag{zip_without_a_lock}" in content)

print("=== 10. zip_enc.zip (password: password) ===")
try:
    import pyzipper
    with pyzipper.AESZipFile(os.path.join(OUT, "zip_enc.zip")) as zf:
        zf.setpassword(b"password")
        content = zf.read("flag.txt").decode()
    check("zip_enc decrypted to flag", "flag{cracked_with_rockyou}" in content)
except ImportError:
    check("zip_enc (pyzipper required)", False, "pyzipper not installed")
except Exception as e:
    check("zip_enc decrypted", False, str(e))

print("=== 11. nested.zip ===")
with zipfile.ZipFile(os.path.join(OUT, "nested.zip")) as outer:
    inner_bytes = outer.read("inner.zip")
with zipfile.ZipFile(io.BytesIO(inner_bytes)) as inner:
    content = inner.read("secret.txt").decode()
check("nested zip contains flag", "flag{turtles_all_the_way_down}" in content)

print("=== 12. lsb.png ===")
def extract_lsb_png(path: str) -> str:
    import zlib, struct as st
    data = open(path, "rb").read()
    pos = 8
    raw_idat = b""
    while pos < len(data) - 12:
        length = st.unpack_from(">I", data, pos)[0]
        ctype = data[pos+4:pos+8]
        chunk_data = data[pos+8:pos+8+length]
        if ctype == b"IDAT":
            raw_idat += chunk_data
        pos += 12 + length
    raw = zlib.decompress(raw_idat)
    width = 64
    bits = []
    offset = 0
    for y in range(64):
        offset += 1  # skip filter byte
        for x in range(width):
            r = raw[offset]
            bits.append(r & 1)
            offset += 4  # RGBA
    chars = []
    for i in range(0, len(bits) - 7, 8):
        byte = int("".join(str(b) for b in bits[i:i+8]), 2)
        if byte == 0:
            break
        chars.append(chr(byte))
    return "".join(chars)

extracted = extract_lsb_png(os.path.join(OUT, "lsb.png"))
check("lsb.png contains flag", "flag{pixels_hide_secrets}" in extracted, repr(extracted[:40]))

print("=== 13. lsb.wav ===")
def extract_lsb_wav(path: str) -> str:
    with wave.open(path, "r") as wf:
        frames = wf.readframes(wf.getnframes())
        samples = struct.unpack(f"<{len(frames)//2}h", frames)
    bits = [s & 1 for s in samples]
    chars = []
    for i in range(0, len(bits) - 7, 8):
        byte = int("".join(str(b) for b in bits[i:i+8]), 2)
        if byte == 0:
            break
        chars.append(chr(byte))
    return "".join(chars)

extracted = extract_lsb_wav(os.path.join(OUT, "lsb.wav"))
check("lsb.wav contains flag", "flag{audio_waves_carry_data}" in extracted, repr(extracted[:40]))

print("=== 14. token.jwt ===")
raw = read_text("token.jwt")
parts = raw.split(".")
payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
payload = json.loads(base64.urlsafe_b64decode(payload_b64))
check("jwt payload has flag", "flag{json_web_tokens_decoded}" in payload.get("flag", ""))

print("=== 15. xor_hex.txt ===")
KEY = 0x42
xored = bytes.fromhex(read_text("xor_hex.txt"))
decoded = bytes(b ^ KEY for b in xored).decode()
check("xor decodes to flag", "flag{xor_key_recovered}" in decoded)

print("=== 16. morse.txt ===")
morse_table = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9",
    "..--.-": "_", "-.--." : "{", "-.--.-": "}",
}
decoded_morse = "".join(
    morse_table.get(tok, "?") if tok != "/" else " "
    for tok in read_text("morse.txt").split()
).lower()
check("morse decodes to flag", "flag{dit_dah_dit}" in decoded_morse)

print("=== 17. binary_embed.bin ===")
content = read("binary_embed.bin")
check("binary contains flag string", b"flag{binary_needle_in_haystack}" in content)

print("=== 18. url_encoded.txt ===")
decoded = unquote(read_text("url_encoded.txt"))
check("url decodes to flag", "flag{percent_decoded_perfectly}" in decoded)

print("=== 19. unicode_escape.txt ===")
raw = read_text("unicode_escape.txt")
decoded = raw.encode().decode("unicode_escape")
check("unicode escape decodes to flag", "flag{unicode_escape_sequences}" in decoded)

print("=== 20. comment.png ===")
def read_png_text(path: str) -> str:
    data = open(path, "rb").read()
    pos = 8
    texts = []
    while pos < len(data) - 12:
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos+4:pos+8]
        chunk_data = data[pos+8:pos+8+length]
        if ctype == b"tEXt":
            nul = chunk_data.index(b"\x00")
            texts.append(chunk_data[nul+1:].decode(errors="replace"))
        pos += 12 + length
    return " ".join(texts)

text = read_png_text(os.path.join(OUT, "comment.png"))
check("png tEXt contains flag", "flag{hidden_in_plain_metadata}" in text)

# ── summary ──────────────────────────────────────────────────────────────────
print(f"\n{passed}/{passed+failed} checks passed")
if failed:
    raise SystemExit(1)
