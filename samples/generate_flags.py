#!/usr/bin/env python3
"""
generate_flags.py — create all test flag files in samples/
Run once from the samples/ directory: python generate_flags.py
"""
import base64
import hashlib
import io
import json
import os
import struct
import wave
import zipfile

# ---------------------------------------------------------------------------
# Flags — each file gets a unique flag value
# ---------------------------------------------------------------------------
FLAGS = {
    "plain":          "flag{plaintext_is_too_easy}",
    "b64":            "flag{base64_decoded_in_a_flash}",
    "hex":            "flag{hex_encoding_unmasked}",
    "rot13":          "flag{rotation_is_not_encryption}",
    "double_b64":     "flag{double_wrapped_like_a_gift}",
    "b64_then_hex":   "flag{chain_of_encodings_unravelled}",
    "reversed":       "flag{mirror_mirror_on_the_wall}",
    "atbash":         "flag{caesar_would_be_jealous}",
    "zip_plain":      "flag{zip_without_a_lock}",
    "zip_enc":        "flag{cracked_with_rockyou}",
    "nested_zip":     "flag{turtles_all_the_way_down}",
    "lsb_png":        "flag{pixels_hide_secrets}",
    "lsb_wav":        "flag{audio_waves_carry_data}",
    "jwt":            "flag{json_web_tokens_decoded}",
    "xor":            "flag{xor_key_recovered}",
    "morse":          "flag{dit_dah_dit}",
    "binary_embed":   "flag{binary_needle_in_haystack}",
    "url":            "flag{percent_decoded_perfectly}",
    "unicode_escape": "flag{unicode_escape_sequences}",
    "comment_png":    "flag{hidden_in_plain_metadata}",
}

OUT = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def write(name: str, data: bytes) -> None:
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(data)
    print(f"  wrote {name}  ({len(data)} bytes)")


def write_text(name: str, text: str) -> None:
    write(name, text.encode())


def atbash(s: str) -> str:
    result = []
    for c in s:
        if "a" <= c <= "z":
            result.append(chr(ord("z") - (ord(c) - ord("a"))))
        elif "A" <= c <= "Z":
            result.append(chr(ord("Z") - (ord(c) - ord("A"))))
        else:
            result.append(c)
    return "".join(result)


def rot13(s: str) -> str:
    result = []
    for c in s:
        if "a" <= c <= "z":
            result.append(chr((ord(c) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= c <= "Z":
            result.append(chr((ord(c) - ord("A") + 13) % 26 + ord("A")))
        else:
            result.append(c)
    return "".join(result)


def to_morse(s: str) -> str:
    table = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".",
        "F": "..-.", "G": "--.", "H": "....", "I": "..", "J": ".---",
        "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---",
        "P": ".--.", "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
        "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--",
        "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
        "3": "...--", "4": "....-", "5": ".....", "6": "-....",
        "7": "--...", "8": "---..", "9": "----.",
        "_": "..--.-",  # ITU-R standard underscore
        "{": "-.--.",   # Morse for opening parenthesis (CTF convention for {)
        "}": "-.--.-",  # Morse for closing parenthesis (CTF convention for })
    }
    words = []
    for c in s.upper():
        if c == " ":
            words.append("/")
        else:
            words.append(table.get(c, "?"))
    return " ".join(words)


# ---------------------------------------------------------------------------
# 1. Plain text
# ---------------------------------------------------------------------------
print("[1] plain.txt")
write_text("plain.txt", FLAGS["plain"] + "\n")

# ---------------------------------------------------------------------------
# 2. Base64
# ---------------------------------------------------------------------------
print("[2] b64.txt")
write_text("b64.txt", base64.b64encode(FLAGS["b64"].encode()).decode() + "\n")

# ---------------------------------------------------------------------------
# 3. Hex
# ---------------------------------------------------------------------------
print("[3] hex.txt")
write_text("hex.txt", FLAGS["hex"].encode().hex() + "\n")

# ---------------------------------------------------------------------------
# 4. ROT13
# ---------------------------------------------------------------------------
print("[4] rot13.txt")
write_text("rot13.txt", rot13(FLAGS["rot13"]) + "\n")

# ---------------------------------------------------------------------------
# 5. Double Base64
# ---------------------------------------------------------------------------
print("[5] double_b64.txt")
inner = base64.b64encode(FLAGS["double_b64"].encode())
write_text("double_b64.txt", base64.b64encode(inner).decode() + "\n")

# ---------------------------------------------------------------------------
# 6. Base64 then hex
# ---------------------------------------------------------------------------
print("[6] b64_hex.txt")
b64_bytes = base64.b64encode(FLAGS["b64_then_hex"].encode())
write_text("b64_hex.txt", b64_bytes.hex() + "\n")

# ---------------------------------------------------------------------------
# 7. Reversed
# ---------------------------------------------------------------------------
print("[7] reversed.txt")
write_text("reversed.txt", FLAGS["reversed"][::-1] + "\n")

# ---------------------------------------------------------------------------
# 8. Atbash
# ---------------------------------------------------------------------------
print("[8] atbash.txt")
write_text("atbash.txt", atbash(FLAGS["atbash"]) + "\n")

# ---------------------------------------------------------------------------
# 9. Unencrypted ZIP
# ---------------------------------------------------------------------------
print("[9] zip_plain.zip")
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("flag.txt", FLAGS["zip_plain"] + "\n")
write("zip_plain.zip", buf.getvalue())

# ---------------------------------------------------------------------------
# 10. Encrypted ZIP  (ZipCrypto — password: "password")
# ---------------------------------------------------------------------------
print("[10] zip_enc.zip  (password: password)")
try:
    import pyzipper
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w",
                             compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"password")
        zf.writestr("flag.txt", FLAGS["zip_enc"] + "\n")
    write("zip_enc.zip", buf.getvalue())
except ImportError:
    # Fall back to ZipCrypto (stdlib doesn't write encrypted; skip)
    print("  [SKIP] pyzipper not available — zip_enc.zip skipped")

# ---------------------------------------------------------------------------
# 11. Nested ZIP  (zip inside zip)
# ---------------------------------------------------------------------------
print("[11] nested.zip")
inner_buf = io.BytesIO()
with zipfile.ZipFile(inner_buf, "w") as inner_zf:
    inner_zf.writestr("secret.txt", FLAGS["nested_zip"] + "\n")
outer_buf = io.BytesIO()
with zipfile.ZipFile(outer_buf, "w") as outer_zf:
    outer_zf.writestr("inner.zip", inner_buf.getvalue())
write("nested.zip", outer_buf.getvalue())

# ---------------------------------------------------------------------------
# 12. PNG with LSB-embedded flag
# ---------------------------------------------------------------------------
print("[12] lsb.png")

def make_png_with_lsb(flag: str) -> bytes:
    """Create a minimal 64x64 RGBA PNG and embed flag in LSB of R channel."""
    import zlib

    width, height = 64, 64
    flag_bits = "".join(f"{b:08b}" for b in flag.encode()) + "00000000"  # null terminator

    # Build raw pixel rows
    rows = []
    bit_idx = 0
    for y in range(height):
        row = bytearray()
        for x in range(width):
            r = 200
            g = 100
            b = 50
            a = 255
            if bit_idx < len(flag_bits):
                # Embed one bit in LSB of red channel
                r = (r & 0xFE) | int(flag_bits[bit_idx])
                bit_idx += 1
            row += bytes([r, g, b, a])
        rows.append(row)

    def make_chunk(name: bytes, data: bytes) -> bytes:
        c = name + data
        crc = zlib.crc32(c) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + c + struct.pack(">I", crc)

    # IHDR
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    ihdr = make_chunk(b"IHDR", ihdr_data)

    # IDAT — filter byte 0 (None) before each row
    raw = b"".join(b"\x00" + bytes(row) for row in rows)
    compressed = zlib.compress(raw, 9)
    idat = make_chunk(b"IDAT", compressed)

    # IEND
    iend = make_chunk(b"IEND", b"")

    return b"\x89PNG\r\n\x1a\n" + ihdr + idat + iend


write("lsb.png", make_png_with_lsb(FLAGS["lsb_png"]))

# ---------------------------------------------------------------------------
# 13. WAV with LSB-embedded flag  (same approach as steganalysis.py)
# ---------------------------------------------------------------------------
print("[13] lsb.wav")

def make_wav_with_lsb(flag: str) -> bytes:
    sample_rate = 16000
    duration = 1.0
    n_samples = int(sample_rate * duration)

    # Generate simple sine-like carrier
    import math
    samples = []
    for i in range(n_samples):
        v = int(16000 * math.sin(2 * math.pi * 440 * i / sample_rate))
        samples.append(max(-32768, min(32767, v)))

    flag_bits = "".join(f"{b:08b}" for b in flag.encode()) + "00000000"
    for i, bit in enumerate(flag_bits):
        if i >= len(samples):
            break
        samples[i] = (samples[i] & ~1) | int(bit)

    buf = io.BytesIO()
    with wave.open(buf, "w") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(struct.pack(f"<{len(samples)}h", *samples))
    return buf.getvalue()

write("lsb.wav", make_wav_with_lsb(FLAGS["lsb_wav"]))

# ---------------------------------------------------------------------------
# 14. JWT with flag in claims  (unsigned / none algorithm)
# ---------------------------------------------------------------------------
print("[14] token.jwt")
header  = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=")
payload = base64.urlsafe_b64encode(json.dumps({
    "sub": "ctf_player",
    "flag": FLAGS["jwt"],
    "iat": 1700000000,
}).encode()).rstrip(b"=")
write_text("token.jwt", f"{header.decode()}.{payload.decode()}.\n")

# ---------------------------------------------------------------------------
# 15. XOR-encoded flag  (key = 0x42, output as hex)
# ---------------------------------------------------------------------------
print("[15] xor_hex.txt")
KEY = 0x42
xored = bytes(b ^ KEY for b in FLAGS["xor"].encode())
write_text("xor_hex.txt", xored.hex() + "\n")

# ---------------------------------------------------------------------------
# 16. Morse code
# ---------------------------------------------------------------------------
print("[16] morse.txt")
write_text("morse.txt", to_morse(FLAGS["morse"]) + "\n")

# ---------------------------------------------------------------------------
# 17. Binary file with flag string embedded among noise
# ---------------------------------------------------------------------------
print("[17] binary_embed.bin")
import random
rng = random.Random(0xDEADBEEF)
noise_pre  = bytes(rng.randint(0, 255) for _ in range(256))
noise_post = bytes(rng.randint(0, 255) for _ in range(256))
write("binary_embed.bin", noise_pre + FLAGS["binary_embed"].encode() + noise_post)

# ---------------------------------------------------------------------------
# 18. URL-encoded flag
# ---------------------------------------------------------------------------
print("[18] url_encoded.txt")
from urllib.parse import quote
write_text("url_encoded.txt", quote(FLAGS["url"]) + "\n")

# ---------------------------------------------------------------------------
# 19. Unicode escape sequences  (\uXXXX)
# ---------------------------------------------------------------------------
print("[19] unicode_escape.txt")
escaped = "".join(f"\\u{ord(c):04x}" for c in FLAGS["unicode_escape"])
write_text("unicode_escape.txt", escaped + "\n")

# ---------------------------------------------------------------------------
# 20. PNG with flag in tEXt metadata chunk
# ---------------------------------------------------------------------------
print("[20] comment.png")

def make_png_with_comment(flag: str) -> bytes:
    import zlib

    width, height = 8, 8
    rows = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            row += bytes([0x42, 0x42, 0x42, 0xFF])  # RGBA
        rows.append(row)

    def make_chunk(name: bytes, data: bytes) -> bytes:
        c = name + data
        crc = zlib.crc32(c) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + c + struct.pack(">I", crc)

    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    ihdr = make_chunk(b"IHDR", ihdr_data)

    # tEXt chunk: keyword NUL text
    keyword = b"Comment"
    text_data = keyword + b"\x00" + flag.encode()
    text_chunk = make_chunk(b"tEXt", text_data)

    raw = b"".join(b"\x00" + bytes(row) for row in rows)
    compressed = zlib.compress(raw, 9)
    idat = make_chunk(b"IDAT", compressed)
    iend = make_chunk(b"IEND", b"")

    return b"\x89PNG\r\n\x1a\n" + ihdr + text_chunk + idat + iend

write("comment.png", make_png_with_comment(FLAGS["comment_png"]))

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------
print(f"\nDone — {len(FLAGS)} flag files generated in {OUT}")
print("\nFlag summary:")
for name, flag in FLAGS.items():
    print(f"  {flag}")
