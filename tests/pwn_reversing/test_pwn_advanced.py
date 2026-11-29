"""Tests for advanced pwn primitives:
- Shellcraft (Linux x86_64, x86, cat flag, XOR encoder)
- Sigreturn (SROP) frame builder for x86_64
- Format string arbitrary memory write generator (fmtstr_payload)
"""

from __future__ import annotations

import struct
import pytest

from ctf_toolkit.pwn.shellcraft import (
    cat_flag_x86_64,
    encode_xor,
    has_badchars,
    is_null_free,
    sh_x86,
    sh_x86_64,
)
from ctf_toolkit.pwn.rop import SigreturnFrameX86_64, build_sigreturn_frame_x86_64
from ctf_toolkit.pwn.format_string import fmtstr_payload


def test_shellcraft_sh_x86_64():
    sc = sh_x86_64()
    assert len(sc) == 24
    # Must invoke sys_execve (rax = 59 = 0x3b), not execveat (0x142)
    assert sc[:3] == b"\x6a\x3b\x58"
    assert sc.endswith(b"\x0f\x05")
    assert is_null_free(sc)
    assert b"/bin//sh" in sc or b"//bin/sh" in sc
    assert not has_badchars(sc, b"\x00")


def test_shellcraft_sh_x86():
    sc = sh_x86()
    assert len(sc) == 23
    assert is_null_free(sc)
    assert b"/bin" in sc and b"//sh" in sc
    assert not has_badchars(sc, b"\x00")


def test_shellcraft_cat_flag():
    sc = cat_flag_x86_64("flag.txt")
    assert b"flag.txt" in sc
    assert len(sc) > 30


def test_shellcraft_xor_encoder():
    raw_payload = b"\x31\xc0\x50\x68\x2f\x2f\x73\x68\x00\x0a\x0d\x90\x90"
    encoded = encode_xor(raw_payload, badchars=b"\x00\x0a\x0d")
    assert not has_badchars(encoded, b"\x00\x0a\x0d")
    # Verify x86_64 decoder stub jumps cleanly to call_pop, loops, and decodes payload
    assert encoded.startswith(b"\xeb\x0e\x5e\x48\x31\xc9")

    # Simulate exact relative RIP offsets in the stub:
    jmp1_target = 2 + struct.unpack_from("<b", encoded, 1)[0]
    assert encoded[jmp1_target] == 0xE8  # call rel32
    call_next_ip = jmp1_target + 5
    call_target = call_next_ip + struct.unpack_from("<i", encoded, jmp1_target + 1)[0]
    assert call_target == 2 and encoded[call_target] == 0x5E  # pop rsi
    rsi = call_next_ip
    rcx = encoded[7]  # mov cl, length
    key = encoded[11]  # xor byte ptr [rsi + rcx - 1], key
    buf = bytearray(encoded)
    while rcx > 0:
        buf[rsi + rcx - 1] ^= key
        rcx -= 1
    jmp2_target = (jmp1_target) + struct.unpack_from("<b", encoded, jmp1_target - 1)[0]
    assert jmp2_target == rsi
    assert bytes(buf[rsi : rsi + len(raw_payload)]) == raw_payload


def test_srop_sigreturn_frame_builder():
    frame = build_sigreturn_frame_x86_64(
        rax=59,
        rdi=0x404000,
        rsi=0,
        rdx=0,
        rsp=0x7fffffffe000,
        rip=0x401234,
    )
    assert len(frame) == 256
    # Check register offsets inside frame
    assert struct.unpack_from("<Q", frame, 0x68)[0] == 0x404000  # rdi
    assert struct.unpack_from("<Q", frame, 0x70)[0] == 0         # rsi
    assert struct.unpack_from("<Q", frame, 0x88)[0] == 0         # rdx
    assert struct.unpack_from("<Q", frame, 0x90)[0] == 59        # rax
    assert struct.unpack_from("<Q", frame, 0xa0)[0] == 0x7fffffffe000  # rsp
    assert struct.unpack_from("<Q", frame, 0xa8)[0] == 0x401234  # rip


def test_fmtstr_payload_64bit():
    target_addr = 0x601018
    target_val = 0x401122
    payload = fmtstr_payload(offset=6, writes={target_addr: target_val}, bits=64)

    # Format specifier should use positional $hhn
    assert b"$hhn" in payload
    # Payload must be aligned to 8-byte boundary
    assert len(payload) % 8 == 0
    # Alignment padding before packed addresses must not insert NUL terminators
    prefix_end = payload.rfind(b"$hhn") + 4
    first_addr_pos = min(payload.find(struct.pack("<Q", target_addr + i)) for i in range(3))
    assert b"\x00" not in payload[:first_addr_pos] and prefix_end <= first_addr_pos
    # Address must be packed at the end of the payload
    assert struct.pack("<Q", target_addr) in payload
    assert struct.pack("<Q", target_addr + 1) in payload
    assert struct.pack("<Q", target_addr + 2) in payload


def test_elf_section_parsing_and_stack_string_deobfuscation():
    import tempfile
    from pathlib import Path
    from ctf_toolkit.binex.elf import parse_elf
    from ctf_toolkit.reversing.transforms import extract_java_class_strings, deobfuscate_script_source
    from ctf_toolkit.triage.dispatcher import AutoTriageDispatcher

    # Build minimal ELF64 containing nibble-swapped [rbp+disp] / movabs stack-string stores
    secret = b"GETSFLAG{elf_stk}"
    enc = bytes(((b & 0x0F) << 4) | (b >> 4) for b in secret)  # nibble swap (17 bytes)
    code = bytearray()
    code.extend(b"\x55\x48\x89\xe5")  # push rbp; mov rbp, rsp
    code.extend(b"\x48\xb8" + enc[0:8])  # movabs rax, imm64
    code.extend(b"\x48\xba" + enc[8:16])  # movabs rdx, imm64
    code.extend(b"\x48\x89\x45\xe0")  # mov [rbp-0x20], rax
    code.extend(b"\x48\x89\x55\xe8")  # mov [rbp-0x18], rdx
    code.extend(b"\xc6\x45\xf0" + bytes([enc[16]]))  # mov byte ptr [rbp-0x10], imm8
    code.extend(b"\xc9\xc3")  # leave; ret

    # Minimal valid ELF64 header (e_phnum=0, e_shnum=0) + machine code
    ehdr = bytearray(64)
    ehdr[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 0x3E, 1, 0x401000, 0, 0, 0, 64, 56, 0, 64, 0, 0)
    elf_blob = bytes(ehdr) + bytes(code)

    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tf:
        tf.write(elf_blob)
        tf_path = Path(tf.name)
    try:
        parsed = parse_elf(str(tf_path))
        assert parsed["is_elf"] and isinstance(parsed["sections"], list)
        disp = AutoTriageDispatcher.dispatch_file(tf_path)
        assert "ELF_Pwn_Specialist" in disp["dispatched_specialists"]
        assert "GETSFLAG{elf_stk}" in disp["flags_found"]
    finally:
        tf_path.unlink(missing_ok=True)

    # Verify JVM .class constant-pool reverse + iastore bytecode array XOR inversion
    payload_b = b"GETSFLAG{jvm_arr}"
    xored = [b ^ 0x5A for b in payload_b]
    cls_bytes = bytearray(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d\x00\x02")
    cls_bytes.extend(b"\x01\x00\x11" + b"GETSFLAG{jvm_cp}"[::-1])  # CONSTANT_Utf8 reversed
    for idx_i, val_b in enumerate(xored):
        cls_bytes.extend(b"\x59")  # dup
        cls_bytes.extend((bytes([3 + idx_i]) if idx_i <= 5 else b"\x10" + bytes([idx_i])))
        cls_bytes.extend(b"\x10" + struct.pack(">b", val_b if val_b < 128 else val_b - 256))
        cls_bytes.extend(b"\x4f")  # iastore
    cls_strs = extract_java_class_strings(bytes(cls_bytes))
    assert any("GETSFLAG{jvm_cp}" in s for s in cls_strs)
    assert any("GETSFLAG{jvm_arr}" in s for s in cls_strs)

    # Verify script deobfuscator recovers charcode shift & split literals
    shifted_arr = [(b + 13) % 256 for b in b"GETSFLAG{py_shift}"]
    src = f'enc = {shifted_arr}\npart1 = "GETSFLAG{{split_"\npart2 = "lit}}"'
    dec_src = deobfuscate_script_source(src)
    assert any("GETSFLAG{py_shift}" in s for s in dec_src)
    assert any("GETSFLAG{split_lit}" in s for s in dec_src)


def test_fmtstr_payload_32bit():
    target_addr = 0x0804A010
    target_val = 0x0804856B
    payload = fmtstr_payload(offset=4, writes={target_addr: target_val}, bits=32)

    assert b"$hhn" in payload
    assert len(payload) % 4 == 0
    assert struct.pack("<I", target_addr) in payload
