from __future__ import annotations

import shutil
import subprocess
from pathlib import Path


def _select_decompiler() -> list[str]:
    if shutil.which("pycdc"):
        return ["pycdc"]
    if shutil.which("uncompyle6"):
        return ["uncompyle6", "--stdout"]
    raise FileNotFoundError("pycdc atau uncompyle6 tidak ditemukan")


def decompile_pyc(path: str) -> tuple[str, str]:
    file_path = Path(path)
    if file_path.suffix.lower() != ".pyc":
        raise ValueError("file harus berekstensi .pyc")
    if not file_path.exists():
        raise ValueError("file tidak ditemukan")
    cmd = _select_decompiler()
    proc = subprocess.run(
        [*cmd, str(file_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or "decompiler gagal"
        raise ValueError(err)
    return cmd[0], proc.stdout


def decompile_pyc_if_applicable(path: str) -> tuple[str, str] | None:
    file_path = Path(path)
    if file_path.suffix.lower() != ".pyc":
        return None
    return decompile_pyc(path)

def _parse_pyc_marshal_raw(raw_bytes: bytes) -> tuple[list[list[int]], list[str]]:
    """Parse Python 3.8-3.13 .pyc marshal streams without matching interpreter version."""
    import struct

    if len(raw_bytes) <= 16:
        return [], []
    magic = int.from_bytes(raw_bytes[:2], "little")
    data = raw_bytes[16:]
    pos = 0
    refs: list[object] = []
    tuples: list[list[int]] = []
    strings: list[str] = []

    def _read_obj() -> object:
        nonlocal pos
        if pos >= len(data):
            return None
        code = data[pos]
        pos += 1
        flag = bool(code & 0x80)
        t = code & 0x7F
        idx: int | None = None
        if flag:
            idx = len(refs)
            refs.append(None)

        val: object = None
        if t == ord("N"):
            val = None
        elif t == ord("T"):
            val = True
        elif t == ord("F"):
            val = False
        elif t == ord("."):
            val = Ellipsis
        elif t == ord("0"):
            return None
        elif t == ord("i") and pos + 4 <= len(data):
            val = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif t == ord("I") and pos + 8 <= len(data):
            val = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        elif t == ord("f") and pos < len(data):
            n = data[pos]
            pos += 1 + n
        elif t == ord("g"):
            pos += 8
        elif t in (ord("s"), ord("t"), ord("u")) and pos + 4 <= len(data):
            n = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            b = data[pos : pos + n]
            pos += n
            val = b if t == ord("s") else b.decode("utf-8", "ignore")
            if isinstance(val, str):
                strings.append(val)
        elif t in (ord("a"), ord("A")) and pos + 4 <= len(data):
            n = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            val = data[pos : pos + n].decode("latin1", "ignore")
            pos += n
            strings.append(val)
        elif t in (ord("z"), ord("Z")) and pos < len(data):
            n = data[pos]
            pos += 1
            val = data[pos : pos + n].decode("latin1", "ignore")
            pos += n
            strings.append(val)
        elif t == ord("r") and pos + 4 <= len(data):
            ref_i = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            val = refs[ref_i] if ref_i < len(refs) else None
        elif t in (ord(")"), ord("(")):
            if t == ord(")") and pos < len(data):
                n = data[pos]
                pos += 1
            elif pos + 4 <= len(data):
                n = struct.unpack_from("<I", data, pos)[0]
                pos += 4
            else:
                n = 0
            items = [_read_obj() for _ in range(min(n, 4096))]
            val = tuple(items)
            if len(items) >= 6 and all(isinstance(x, int) and 0 <= x <= 255 for x in items):
                tuples.append(items)  # type: ignore[arg-type]
        elif t in (ord("["), ord(">"), ord("<")) and pos + 4 <= len(data):
            n = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            val = [_read_obj() for _ in range(min(n, 4096))]
        elif t == ord("{"):
            d: dict[object, object] = {}
            while pos < len(data):
                k = _read_obj()
                if k is None and pos <= len(data) and data[pos - 1] == ord("0"):
                    break
                v = _read_obj()
                d[k] = v
            val = d
        elif t == ord("l") and pos + 4 <= len(data):
            n = struct.unpack_from("<i", data, pos)[0]
            pos += 4 + abs(n) * 2
            val = 0
        elif t == ord("c"):
            header_ints = 20 if magic >= 3495 else 24
            if pos + header_ints <= len(data):
                pos += header_ints
                _read_obj()  # code
                _read_obj()  # consts
                _read_obj()  # names
                _read_obj()  # varnames / localsplusnames
                _read_obj()  # freevars / localspluskinds
                if magic < 3495:
                    _read_obj()  # cellvars
                _read_obj()  # filename
                _read_obj()  # name
                if magic >= 3495:
                    _read_obj()  # qualname
                if pos + 4 <= len(data):
                    pos += 4  # firstlineno
                _read_obj()  # lnotab / linetable
                if magic >= 3495:
                    _read_obj()  # exceptiontable
            val = "<code_obj>"

        if idx is not None:
            refs[idx] = val
        return val

    try:
        _read_obj()
    except Exception:
        pass
    return tuples, strings


def extract_pyc_constants_raw(data_or_path: bytes | str | Path) -> list[str]:
    """
    Extract embedded string constants and decode candidate Base32/Base64/ASCII tokens
    from compiled Python bytecode (.pyc) directly from raw bytes, independent of Python runtime version.
    """
    import base64
    import re

    raw_bytes: bytes
    if isinstance(data_or_path, (str, Path)):
        with open(data_or_path, "rb") as f:
            raw_bytes = f.read()
    else:
        raw_bytes = data_or_path

    extracted: list[str] = []
    _, marshal_strs = _parse_pyc_marshal_raw(raw_bytes)
    for s in marshal_strs:
        if s and s not in extracted:
            extracted.append(s)
        rev = s[::-1]
        if rev and rev not in extracted:
            extracted.append(rev)
        if len(s) >= 8:
            try:
                dec_b85 = base64.b85decode(s.encode("ascii")).decode("utf-8", errors="ignore")
                if dec_b85.isprintable() and len(dec_b85) >= 3 and dec_b85 not in extracted:
                    extracted.append(dec_b85)
            except Exception:
                pass

    # 1. Regex search for printable ASCII strings length >= 4 including braces and punctuation
    ascii_matches = re.findall(rb"[A-Za-z0-9+/=_ \-{}!?:@#$%\^&*()]{4,}", raw_bytes)
    # Also scan pure Base64 / Base32 spans directly so marshal length prefixes like '$' do not poison matches.
    b64_tokens = re.findall(rb"[A-Za-z0-9+/]{8,}={0,2}", raw_bytes)
    b32_tokens = re.findall(rb"[A-Z2-7]{8,}={0,6}", raw_bytes)

    for m in ascii_matches + b64_tokens + b32_tokens:
        s = m.decode("latin1", errors="ignore").strip()
        if s and s not in extracted:
            extracted.append(s)

        # Candidate Base32 check
        clean_b32 = s.rstrip("=")
        if len(clean_b32) >= 8 and re.match(r"^[A-Z2-7]+$", clean_b32):
            padded = clean_b32 + "=" * ((8 - len(clean_b32) % 8) % 8)
            try:
                dec = base64.b32decode(padded).decode("utf-8", errors="ignore")
                if dec.isprintable() and len(dec) >= 3 and dec not in extracted:
                    extracted.append(dec)
            except Exception:
                pass

        # Candidate Base64 check
        clean_b64 = s.rstrip("=")
        if len(clean_b64) >= 8 and re.match(r"^[A-Za-z0-9+/]+$", clean_b64):
            padded_b64 = clean_b64 + "=" * ((4 - len(clean_b64) % 4) % 4)
            try:
                dec_b64 = base64.b64decode(padded_b64).decode("utf-8", errors="ignore")
                if dec_b64.isprintable() and len(dec_b64) >= 3 and dec_b64 not in extracted:
                    extracted.append(dec_b64)
            except Exception:
                pass

    return extracted


def solve_pyc_byte_transform(
    pyc_bytes: bytes,
    mode: str = "auto",
    key: int = 0,
    key2: int = 0,
) -> list[str]:
    """
    Extract byte/integer sequences from Python `.pyc` marshal streams and invert common
    byte transformations (`add`, `sub`, `xor`, `not`, `rol`, `ror`, `gray`, `index_sub`, `index_add`).
    """
    import re

    candidates: list[str] = list(extract_pyc_constants_raw(pyc_bytes))
    marshal_tuples, _ = _parse_pyc_marshal_raw(pyc_bytes)
    int_seqs: list[list[int]] = list(marshal_tuples)

    # Also scan sequential TYPE_INT (0x69 or 0xe9 with FLAG_REF) as fallback
    cur_seq: list[int] = []
    i = 0
    while i < len(pyc_bytes) - 5:
        if pyc_bytes[i] in (0x69, 0xE9):
            val = int.from_bytes(pyc_bytes[i + 1 : i + 5], "little", signed=True)
            if 0 <= val <= 255:
                cur_seq.append(val)
                i += 5
                continue
        if len(cur_seq) >= 6:
            int_seqs.append(cur_seq)
        cur_seq = []
        i += 1
    if len(cur_seq) >= 6:
        int_seqs.append(cur_seq)

    flag_re = re.compile(
        r"(?:TECHCOMFEST\d*|COMPFEST\d*|GEMASTIK\d*|WRECKIT\d*|HOLOGY\d*|SLASHROOT\d*|GETSFLAG|CTFLEARN|picoCTF|SEKAI|HIDC\d*|ARA\d*|CHTB|HTB|THM|ASIS|DICE|HOPE|OOO|ARKAV|LACTF|ACTF|LKS|CTF|FLAG|CT)\{[ -~]+\}",
        re.IGNORECASE,
    )

    for seq in int_seqs:
        raw = bytes(seq)
        transforms: list[bytes] = [
            raw,
            raw[::-1],
            bytes((~b) & 0xFF for b in raw),
            bytes((b + idx) & 0xFF for idx, b in enumerate(raw)),
            bytes((b - idx) & 0xFF for idx, b in enumerate(raw)),
            bytes(b ^ (idx & 0xFF) for idx, b in enumerate(raw)),
        ]
        # Gray code inverse: b ^ (b >> 1) ^ (b >> 2) ...
        gray_inv = []
        for b in raw:
            g = b
            for sh in (1, 2, 4):
                g ^= g >> sh
            gray_inv.append(g)
        transforms.append(bytes(gray_inv))

        for rot in range(1, 8):
            transforms.append(bytes(((b >> rot) | (b << (8 - rot))) & 0xFF for b in raw))
            transforms.append(bytes(((b << rot) | (b >> (8 - rot))) & 0xFF for b in raw))

        if key:
            transforms.extend([
                bytes((b + key) & 0xFF for b in raw),
                bytes((b - key) & 0xFF for b in raw),
                bytes(b ^ (key & 0xFF) for b in raw),
            ])
            if key2:
                transforms.append(
                    bytes(b ^ ((key2 if (idx & 1) else key) & 0xFF) for idx, b in enumerate(raw))
                )
        else:
            for k in range(1, 256):
                transforms.append(bytes((b - k) & 0xFF for b in raw))
                transforms.append(bytes(b ^ k for b in raw))

        for t in transforms:
            text = t.decode("latin-1", errors="ignore")
            if flag_re.search(text) and text not in candidates:
                candidates.insert(0, text)
    return candidates
