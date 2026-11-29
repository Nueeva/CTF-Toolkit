from __future__ import annotations

import base64
import binascii
import re
from ctf_toolkit.crypto.encoding import smart_decode
from ctf_toolkit.utils.flag_manager import get_flag_manager


def _strip_label_and_note(raw_text: str) -> str:
    """Strip harmless filename/field label prefixes and trailing parenthetical hint lines."""
    s = raw_text.strip()
    # Multi-line file header e.g. "cipher.txt:\n\n..."
    stripped = re.sub(r"^[A-Za-z0-9_.\-]+:\s*\n+", "", s, count=1)
    if stripped and stripped != s:
        s = stripped.strip()
    # Strip trailing parenthetical hint line e.g. "\n(Morse, pemisah '/')"
    lines = s.splitlines()
    if len(lines) >= 2 and lines[-1].strip().startswith("(") and lines[-1].strip().endswith(")"):
        candidate = "\n".join(lines[:-1]).strip()
        if candidate:
            s = candidate
            lines = s.splitlines()
    # Single-line field label prefix e.g. "base45: K09WTA..." or "resi: 71 69 84..."
    # Skip when multiline key/value parameter blocks exist (e.g. "key: ...\nct: ...")
    if len(lines) == 1:
        m = re.match(
            r"^(?:ciphertext|cipher|ct|base45|base58|base85|ascii85|b45|b58|b64|hex|data|resi|x-flag|flag|token)\s*:\s*(.+)$",
            s,
            re.IGNORECASE,
        )
        if m and m.group(1).strip():
            s = m.group(1).strip()
    return s


def _is_clean_text(cand: bytes, min_ratio: float = 0.85) -> bool:
    if not cand:
        return False
    printable = sum(1 for b in cand if 32 <= b <= 126 or b in (9, 10, 13))
    return (printable / len(cand)) >= min_ratio


def auto_decode_layers(data: bytes | str, max_layers: int = 8) -> bytes:
    """
    Peel nested encoding layers (Hex, Base64, Base32, Base45, Base58, Base85, ASCII85, UUencode, ROT13)
    automatically until a flag pattern or terminal plaintext is reached.
    """
    curr = data.encode("utf-8") if isinstance(data, str) else bytes(data)

    head_text = curr.decode("utf-8", errors="ignore")
    normalized = _strip_label_and_note(head_text)
    if normalized and normalized != head_text.strip():
        curr = normalized.encode("utf-8")

    for _ in range(max_layers):
        text = curr.decode("utf-8", errors="ignore").strip()
        if not text:
            break
        if get_flag_manager().find_first_flag(text):
            return curr

        next_val: bytes | None = None
        # -0.1 Check UUencode block ("begin <mode> <name> ... \n end")
        if next_val is None and text.startswith("begin ") and "\n" in text:
            try:
                uu_lines = text.splitlines()[1:]
                uu_chunks = []
                for ln in uu_lines:
                    ls = ln.rstrip("\r\n")
                    if not ls or ls in ("`", "end"):
                        continue
                    uu_chunks.append(binascii.a2b_uu(ls))
                cand_uu = b"".join(uu_chunks)
                if cand_uu and _is_clean_text(cand_uu):
                    next_val = cand_uu
            except Exception:
                next_val = None

        # 0. Check Morse code (spaces or '/' separators)
        if next_val is None and re.fullmatch(r"[.\- /_\n]+", text) and (".-" in text or "-." in text or "..." in text or "---" in text):
            try:
                from ctf_toolkit.crypto.morse import morse_decode
                cand_m = morse_decode(text)
                if cand_m and len(cand_m) >= 4 and "?" not in cand_m and "[" not in cand_m:
                    next_val = cand_m.encode("utf-8")
            except Exception:
                next_val = None

        # 0.05 Check 7/8-bit binary ASCII tokens (e.g. "01000111 01000101 ...")
        if next_val is None and re.fullmatch(r"[01\s]{14,}", text):
            bin_tokens = text.split()
            if (len(bin_tokens) >= 2 and all(len(tok) in (7, 8) for tok in bin_tokens)) or (
                len(bin_tokens) == 1 and len(bin_tokens[0]) >= 16 and len(bin_tokens[0]) % 8 == 0
            ):
                try:
                    from ctf_toolkit.crypto.encoding import binary_to_text
                    cand_b = binary_to_text(text)
                    if cand_b and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in cand_b):
                        next_val = cand_b.encode("utf-8")
                except Exception:
                    next_val = None

        # 0.08 Check space/comma-separated decimal ASCII codes (32..126)
        if next_val is None and re.fullmatch(r"\d{2,3}(?:[\s,]+\d{2,3}){3,}", text):
            nums = [int(tok) for tok in re.split(r"[\s,]+", text) if tok]
            if all(32 <= n <= 126 or n in (9, 10, 13) for n in nums):
                next_val = bytes(nums)

        # 0.1 Check A1Z26 / Number sequence (e.g. 3-20-6-1-12-19)
        if next_val is None and re.fullmatch(r"\d{1,2}(?:[- /,.]+\d{1,2})+", text):
            try:
                from ctf_toolkit.crypto.classical import a1z26_decode
                cand_a = a1z26_decode(text)
                if cand_a and len(cand_a) >= 4 and "?" not in cand_a and any(c in cand_a.lower() for c in "aeiou"):
                    next_val = cand_a.encode("utf-8")
            except Exception:
                next_val = None

        # 1. Try Hex
        if next_val is None and len(text) >= 4 and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
            try:
                cand_h = binascii.unhexlify(text)
                if _is_clean_text(cand_h, 0.7):
                    next_val = cand_h
            except Exception:
                next_val = None

        # 2. Try Base85 / Adobe ASCII85 (<~ ... ~>) and bare Ascii85 / RFC 1924 Base85
        if next_val is None and text.startswith("<~") and text.endswith("~>"):
            try:
                next_val = base64.a85decode(text.encode("ascii"), adobe=True)
            except Exception:
                next_val = None

        if next_val is None and len(text) >= 8 and re.fullmatch(r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+", text):
            if any(c in text for c in "!#$%&()*;<=>?@^`{|}~"):
                try:
                    cand_b85 = base64.b85decode(text.encode("ascii"))
                    if _is_clean_text(cand_b85, 0.85):
                        next_val = cand_b85
                except Exception:
                    next_val = None

        if next_val is None and len(text) >= 8 and re.fullmatch(r"[!-u]+", text):
            if any(c in text for c in "!\"#$%&'()*,-.:;<=>?@[\\]^_`"):
                try:
                    cand_a85 = base64.a85decode(text.encode("ascii"), adobe=False)
                    if _is_clean_text(cand_a85, 0.85):
                        next_val = cand_a85
                except Exception:
                    next_val = None

        # 2.5 Try Base45 (RFC 9285)
        if next_val is None and len(text) >= 6 and re.fullmatch(r"[0-9A-Z $%*+\-./:]+", text):
            if any(c in text for c in " $%*+-./:") and ("=" not in text):
                try:
                    from ctf_toolkit.crypto.classical import base45_decode
                    cand_b45 = base45_decode(text)
                    if _is_clean_text(cand_b45, 0.88):
                        next_val = cand_b45
                except Exception:
                    next_val = None

        # 3. Try Base32 & Base32Hex
        if next_val is None and len(text) >= 8 and re.fullmatch(r"[A-Z2-7=]+", text):
            try:
                padded = text + "=" * ((8 - len(text) % 8) % 8)
                cand_b32 = base64.b32decode(padded)
                if _is_clean_text(cand_b32, 0.75):
                    next_val = cand_b32
            except Exception:
                next_val = None

        if next_val is None and len(text) >= 8 and re.fullmatch(r"[0-9A-V=]+", text):
            try:
                from ctf_toolkit.crypto.encoding import base32hex_decode
                cand_32h = base32hex_decode(text)
                if cand_32h and sum(1 for b in cand_32h if 32 <= b <= 126 or b in (9, 10, 13)) >= len(cand_32h) * 0.75:
                    next_val = cand_32h
            except Exception:
                next_val = None

        # 4. Try Base64 / Base64URL
        if next_val is None and len(text) >= 4 and re.fullmatch(r"[A-Za-z0-9+/=\-_]+", text):
            try:
                padded = text + "=" * ((4 - len(text) % 4) % 4)
                cand = base64.urlsafe_b64decode(padded)
                if cand and _is_clean_text(cand, 0.75):
                    next_val = cand
            except Exception:
                next_val = None

        # 4.5 Try Base58 (Bitcoin & Ripple), Base62, Z85, Base91, Base36 fallback
        if next_val is None and len(text) >= 12 and re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", text):
            try:
                from ctf_toolkit.crypto.classical import base58_decode
                cand_b58 = base58_decode(text)
                if _is_clean_text(cand_b58, 0.90) and ("{" in cand_b58.decode("ascii", "ignore") or "=" in cand_b58.decode("ascii", "ignore")):
                    next_val = cand_b58
            except Exception:
                next_val = None

        if next_val is None:
            from ctf_toolkit.crypto.encoding import (
                base36_decode, base45_decode, base58_decode, base58_ripple_decode,
                base62_decode, base85_decode, base91_decode, z85_decode,
            )
            for dec_fn in (base58_decode, base58_ripple_decode, base62_decode, base45_decode, base85_decode, z85_decode, base91_decode, base36_decode):
                try:
                    cand_b = dec_fn(text)
                    if cand_b and len(cand_b) >= 4 and _is_clean_text(cand_b, 0.85):
                        next_val = cand_b
                        break
                except Exception:
                    continue

        # 5. Check all 25 Caesar / ROT shifts & ROT47 for flag pattern
        flag_patt = r"(?:TECHCOMFEST\d*|COMPFEST\d*|GEMASTIK\d*|WRECKIT\d*|HOLOGY\d*|SLASHROOT\d*|GETSFLAG|CTFLEARN|picoCTF|SEKAI|HIDC\d*|ARA\d*|CHTB|HTB|THM|ASIS|DICE|HOPE|OOO|ARKAV|LACTF|ACTF|LKS|CTF|FLAG|CT)\{[^}]+\}"
        if any(c.isalpha() for c in text):
            for shift in range(1, 26):
                shifted = []
                for ch in text:
                    if 'a' <= ch <= 'z':
                        shifted.append(chr((ord(ch) - 97 - shift) % 26 + 97))
                    elif 'A' <= ch <= 'Z':
                        shifted.append(chr((ord(ch) - 65 - shift) % 26 + 65))
                    else:
                        shifted.append(ch)
                cand_caesar = "".join(shifted)
                if re.search(flag_patt, cand_caesar, re.IGNORECASE) or get_flag_manager().find_first_flag(cand_caesar):
                    return cand_caesar.encode("utf-8")

        # 5.1 ROT47
        rot47_chars = []
        for ch in text:
            o = ord(ch)
            if 33 <= o <= 126:
                rot47_chars.append(chr(33 + ((o - 33 + 47) % 94)))
            else:
                rot47_chars.append(ch)
        rot47_str = "".join(rot47_chars)
        if re.search(flag_patt, rot47_str, re.IGNORECASE) or get_flag_manager().find_first_flag(rot47_str):
            return rot47_str.encode("utf-8")

        # 6. Fallback to smart_decode
        if next_val is None:
            try:
                sd = smart_decode(text)
                if isinstance(sd, str) and sd != text and "\ufffd" not in sd:
                    next_val = sd.encode("utf-8")
            except Exception:
                next_val = None

        if next_val is None or next_val == curr:
            break
        curr = next_val

    return curr
