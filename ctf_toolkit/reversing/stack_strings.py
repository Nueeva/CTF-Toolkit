from __future__ import annotations

import re
import struct


def _extract_x86_64_stack_byte_runs(binary: bytes) -> list[bytes]:
    """Scan raw x86/x86_64 machine code for immediate MOVABS / MOV stack-string stores.

    Tracks recent `movabs r64, imm64` register values along short instruction windows
    and commits both `[rbp+disp]` and `[rsp+disp]` immediate stores (64/32/16/8-bit)
    into frame maps so C/C++/Go obfuscated ELF stack buffers are reconstructed in order.
    """
    n = len(binary)
    if n < 10:
        return []

    runs: list[bytes] = []
    seq_movabs = bytearray()
    last_movabs_pos = -100

    rbp_frame: dict[int, int] = {}
    rsp_frame: dict[int, int] = {}
    regs: dict[int, bytes] = {}
    i = 0

    def _flush_map(fmap: dict[int, int]) -> None:
        if len(fmap) < 6:
            fmap.clear()
            return
        keys = sorted(fmap)
        cur = bytearray([fmap[keys[0]]])
        prev = keys[0]
        for k in keys[1:]:
            if k == prev + 1:
                cur.append(fmap[k])
            else:
                if len(cur) >= 6:
                    runs.append(bytes(cur).rstrip(b"\x00"))
                cur = bytearray([fmap[k]])
            prev = k
        if len(cur) >= 6:
            runs.append(bytes(cur).rstrip(b"\x00"))
        fmap.clear()

    def _flush_frames() -> None:
        _flush_map(rbp_frame)
        _flush_map(rsp_frame)

    while i < n:
        b = binary[i]
        # Function prologue / epilogue resets local stack frames cleanly
        if i + 4 <= n and binary[i : i + 4] == b"\x55\x48\x89\xe5":
            _flush_frames()
            regs.clear()
            i += 4
            continue

        # 1. movabs r64, imm64: 48 b8..bf imm64 / 49 b8..bf imm64
        if b in (0x48, 0x49) and i + 10 <= n and 0xB8 <= binary[i + 1] <= 0xBF:
            reg_id = (8 if b == 0x49 else 0) + (binary[i + 1] - 0xB8)
            imm8 = binary[i + 2 : i + 10]
            regs[reg_id] = imm8
            if i - last_movabs_pos <= 48:
                seq_movabs.extend(imm8)
            else:
                if len(seq_movabs) >= 8:
                    runs.append(bytes(seq_movabs).rstrip(b"\x00"))
                seq_movabs = bytearray(imm8)
            last_movabs_pos = i
            i += 10
            continue

        # 2. Store 64-bit reg to [rbp+disp] or [rsp+disp]: 48/4c 89 modrm ...
        if b in (0x48, 0x4C) and i + 4 <= n and binary[i + 1] == 0x89:
            modrm = binary[i + 2]
            mod = modrm >> 6
            reg_id = (8 if b == 0x4C else 0) | ((modrm >> 3) & 7)
            rm = modrm & 7
            if rm == 5 and reg_id in regs:  # [rbp+disp]
                if mod == 1 and i + 4 <= n:
                    disp = struct.unpack_from("<b", binary, i + 3)[0]
                    for idx_b, bv in enumerate(regs[reg_id]):
                        rbp_frame[disp + idx_b] = bv
                    i += 4
                    continue
                if mod == 2 and i + 7 <= n:
                    disp = struct.unpack_from("<i", binary, i + 3)[0]
                    for idx_b, bv in enumerate(regs[reg_id]):
                        rbp_frame[disp + idx_b] = bv
                    i += 7
                    continue
            elif rm == 4 and i + 4 < n and binary[i + 3] == 0x24 and reg_id in regs:  # [rsp+disp]
                if mod == 1 and i + 5 <= n:
                    disp = struct.unpack_from("<b", binary, i + 4)[0]
                    for idx_b, bv in enumerate(regs[reg_id]):
                        rsp_frame[disp + idx_b] = bv
                    i += 5
                    continue
                if mod == 2 and i + 8 <= n:
                    disp = struct.unpack_from("<i", binary, i + 4)[0]
                    for idx_b, bv in enumerate(regs[reg_id]):
                        rsp_frame[disp + idx_b] = bv
                    i += 8
                    continue

        # 3. mov dword ptr [rbp+disp] / [rsp+disp], imm32
        if b == 0xC7 and i + 2 < n:
            op2 = binary[i + 1]
            if op2 == 0x45 and i + 7 <= n:
                disp = struct.unpack_from("<b", binary, i + 2)[0]
                imm = binary[i + 3 : i + 7]
                if sum(1 for x in imm if x != 0) >= 2:
                    for idx_b, bv in enumerate(imm):
                        rbp_frame[disp + idx_b] = bv
                i += 7
                continue
            if op2 == 0x85 and i + 10 <= n:
                disp = struct.unpack_from("<i", binary, i + 2)[0]
                imm = binary[i + 6 : i + 10]
                if sum(1 for x in imm if x != 0) >= 2:
                    for idx_b, bv in enumerate(imm):
                        rbp_frame[disp + idx_b] = bv
                i += 10
                continue
            if op2 == 0x44 and i + 8 <= n and binary[i + 2] == 0x24:
                disp = struct.unpack_from("<b", binary, i + 3)[0]
                imm = binary[i + 4 : i + 8]
                if sum(1 for x in imm if x != 0) >= 2:
                    for idx_b, bv in enumerate(imm):
                        rsp_frame[disp + idx_b] = bv
                i += 8
                continue
            if op2 == 0x84 and i + 11 <= n and binary[i + 2] == 0x24:
                disp = struct.unpack_from("<i", binary, i + 3)[0]
                imm = binary[i + 7 : i + 11]
                if sum(1 for x in imm if x != 0) >= 2:
                    for idx_b, bv in enumerate(imm):
                        rsp_frame[disp + idx_b] = bv
                i += 11
                continue

        # 4. mov word ptr [rbp+disp] / [rsp+disp], imm16
        if b == 0x66 and i + 2 < n and binary[i + 1] == 0xC7:
            op3 = binary[i + 2]
            if op3 == 0x45 and i + 6 <= n:
                disp = struct.unpack_from("<b", binary, i + 3)[0]
                for idx_b, bv in enumerate(binary[i + 4 : i + 6]):
                    rbp_frame[disp + idx_b] = bv
                i += 6
                continue
            if op3 == 0x85 and i + 9 <= n:
                disp = struct.unpack_from("<i", binary, i + 3)[0]
                for idx_b, bv in enumerate(binary[i + 7 : i + 9]):
                    rbp_frame[disp + idx_b] = bv
                i += 9
                continue
            if op3 == 0x44 and i + 7 <= n and binary[i + 3] == 0x24:
                disp = struct.unpack_from("<b", binary, i + 4)[0]
                for idx_b, bv in enumerate(binary[i + 5 : i + 7]):
                    rsp_frame[disp + idx_b] = bv
                i += 7
                continue

        # 5. mov byte ptr [rbp+disp] / [rsp+disp], imm8
        if b == 0xC6 and i + 2 < n:
            op2 = binary[i + 1]
            if op2 == 0x45 and i + 4 <= n:
                disp = struct.unpack_from("<b", binary, i + 2)[0]
                if binary[i + 3] != 0:
                    rbp_frame[disp] = binary[i + 3]
                i += 4
                continue
            if op2 == 0x85 and i + 7 <= n:
                disp = struct.unpack_from("<i", binary, i + 2)[0]
                if binary[i + 6] != 0:
                    rbp_frame[disp] = binary[i + 6]
                i += 7
                continue
            if op2 == 0x44 and i + 5 <= n and binary[i + 2] == 0x24:
                disp = struct.unpack_from("<b", binary, i + 3)[0]
                if binary[i + 4] != 0:
                    rsp_frame[disp] = binary[i + 4]
                i += 5
                continue

        i += 1

    _flush_frames()
    if len(seq_movabs) >= 8:
        runs.append(bytes(seq_movabs).rstrip(b"\x00"))
    return [r for r in runs if r]


def _elf_text_slices(data: bytes) -> list[bytes]:
    """Return compact code slices of an ELF binary covering both entry and main.main tail."""
    if len(data) <= 65536:
        return [data]
    slices = [data[:65536]]
    try:
        if len(data) >= 64 and data[:4] == b"\x7fELF" and data[4] == 2:
            e_shoff = struct.unpack_from("<Q", data, 40)[0]
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
            if e_shoff and e_shentsize >= 64 and e_shoff + e_shnum * e_shentsize <= len(data) and e_shstrndx < e_shnum:
                shstr_off, shstr_sz = struct.unpack_from("<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24)
                shstr = data[shstr_off : shstr_off + shstr_sz]
                for idx in range(e_shnum):
                    base = e_shoff + idx * e_shentsize
                    sh_name, _, _, _, sh_off, sh_sz = struct.unpack_from("<IIQQQQ", data, base)
                    ez = shstr.find(b"\x00", sh_name)
                    if ez != -1 and shstr[sh_name:ez] == b".text" and sh_off + sh_sz <= len(data):
                        if sh_sz <= 65536:
                            slices = [data[sh_off : sh_off + sh_sz]]
                        else:
                            # Scan end of .text (where Go puts user main.* packages) plus start
                            slices = [data[sh_off + sh_sz - 32768 : sh_off + sh_sz], data[sh_off : sh_off + 32768]]
                        break
    except Exception:
        pass
    return slices


_ELF_BRACE_RE = re.compile(
    rb"[A-Za-z0-9_]{2,16}\{[^}\x00-\x1f\x7f]{4,80}\}|\}[^\{\x00-\x1f\x7f]{4,80}\{[A-Za-z0-9_]{2,16}"
)


def _solve_elf_static_flags(data: bytes, flag_finder) -> list[str]:
    """Extract flags from raw ELF x86_64 stack strings and encoded brace/rodata runs cleanly."""
    from ctf_toolkit.reversing.transforms import solve_crackme_byte_transform
    import codecs

    discovered: list[str] = []
    seen_flags: set[str] = set()

    def _record_hits(blob: str | bytes) -> None:
        for hit in flag_finder(blob):
            fl = hit["flag"]
            if fl not in seen_flags:
                seen_flags.add(fl)
                discovered.append(fl)

    # 1. Fast non-backtracking regex scan across whole ELF (covers large Go/Rust .rodata ROT13/reverse)
    for m in _ELF_BRACE_RE.finditer(data):
        cand_s = m.group(0).decode("latin-1", errors="ignore")
        _record_hits(cand_s)
        _record_hits(codecs.decode(cand_s, "rot13"))
        _record_hits(cand_s[::-1])
        if discovered:
            return discovered

    # 2. Reconstructed x86_64 stack byte buffers (covers C/C++/Go .text head and main tail)
    stack_runs: list[bytes] = []
    for code_slice in _elf_text_slices(data):
        stack_runs.extend(_extract_x86_64_stack_byte_runs(code_slice))
    for run in stack_runs:
        _record_hits(run)
        if discovered:
            return discovered

    compact_runs = [r for r in stack_runs if 8 <= len(r) <= 96][:24]
    for run in compact_runs:
        for _label, decoded in solve_crackme_byte_transform(run):
            _record_hits(decoded)
            if discovered:
                return discovered

    # 3. For small ELFs (<= 128KB), also test top compact ASCII strings against byte transforms
    if len(data) <= 131072:
        checked = 0
        for m in re.finditer(rb"[\x21-\x7e]{10,80}", data):
            raw_s = m.group(0)
            if raw_s.startswith((b".", b"_", b"/usr", b"/lib", b"GCC:", b"GLIBC", b"__")):
                continue
            for _label, decoded in solve_crackme_byte_transform(raw_s):
                _record_hits(decoded)
                if discovered:
                    return discovered
            checked += 1
            if checked >= 16:
                break

    return discovered


def extract_mov_stack_strings(asm_or_bytes: str | bytes) -> list[str]:
    """
    Reconstruct stack strings built via x86/x64 immediate MOV / MOVABS instructions
    (e.g. `mov DWORD PTR [rbp-0x20], 0x53544547` or `movabs rax, 0x...`) in disassembly text
    or raw ELF machine-code bytes. Supports out-of-order stack-offset assignments.
    """
    results: list[str] = []
    if isinstance(asm_or_bytes, (bytes, bytearray)):
        raw_bytes = bytes(asm_or_bytes)
        for run in _extract_x86_64_stack_byte_runs(raw_bytes):
            s = run.decode("latin-1", errors="ignore")
            if s and sum(1 for ch in s if 32 <= ord(ch) <= 126) / len(s) >= 0.8 and s not in results:
                results.append(s)
        text = raw_bytes.decode("latin-1", errors="ignore")
    else:
        text = asm_or_bytes

    # 1. Offset-aware reconstruction for `[rbp-0x20], 0x...` or `[rsp+0x10], 0x...`
    offset_pattern = re.compile(
        r"\[(?P<base>rbp|ebp|rsp|esp)\s*(?P<sign>[+-])\s*(?P<disp>0x[0-9a-fA-F]+|\d+)\]\s*,\s*0x(?P<imm>[0-9a-fA-F]{2,16})",
        re.IGNORECASE,
    )
    offset_entries: list[tuple[int, int, bytes]] = []
    for idx, m in enumerate(offset_pattern.finditer(text)):
        sign = -1 if m.group("sign") == "-" else 1
        disp = int(m.group("disp"), 0) * sign
        imm = m.group("imm")
        if len(imm) % 2 != 0:
            imm = "0" + imm
        raw_be = bytes.fromhex(imm)
        raw_le = raw_be[::-1]
        if all(32 <= b <= 126 or b == 0 for b in raw_le):
            offset_entries.append((disp, idx, raw_le.rstrip(b"\x00")))
        elif all(32 <= b <= 126 or b == 0 for b in raw_be):
            offset_entries.append((disp, idx, raw_be.rstrip(b"\x00")))

    hex_literals = re.findall(r"0x([0-9a-fA-F]{2,16})", text)
    chunks: list[bytes] = []
    for h in hex_literals:
        if len(h) % 2 != 0:
            h = "0" + h
        raw_be = bytes.fromhex(h)
        raw_le = raw_be[::-1]
        if all(32 <= b <= 126 or b == 0 for b in raw_le):
            chunks.append(raw_le.rstrip(b"\x00"))
        elif all(32 <= b <= 126 or b == 0 for b in raw_be):
            chunks.append(raw_be.rstrip(b"\x00"))

    combined = b"".join(chunks).decode("latin-1", errors="ignore")
    for c in chunks:
        if c:
            s = c.decode("latin-1")
            if s not in results:
                results.append(s)
    if combined and combined not in results:
        results.insert(0, combined)

    if len(offset_entries) >= 2:
        offset_entries.sort(key=lambda item: (item[0], item[1]))
        sorted_str = b"".join(item[2] for item in offset_entries).decode("latin-1", errors="ignore")
        if sorted_str and sorted_str not in results:
            results.insert(0, sorted_str)
        elif sorted_str in results and results[0] != sorted_str:
            results.remove(sorted_str)
            results.insert(0, sorted_str)

    return results
