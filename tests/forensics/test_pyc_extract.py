from ctf_toolkit.forensics.pyc_decompile import extract_pyc_constants_raw


def test_extract_pyc_constants_raw_base32() -> None:
    # Synthetic pyc fragment containing Base32 encoded token
    dummy_pyc = (
        b"\x6f\r\r\n\x00\x00\x00\x00"
        b"\xe3\x00\x00\x00"
        b"I5CVIU2GJRAUO63QPFRV6YTBONSTGMS7MNXW443UPU======"
        b"\x00\x00"
    )
    extracted = extract_pyc_constants_raw(dummy_pyc)
    assert "GETSFLAG{pyc_base32_const}" in extracted


def test_extract_pyc_constants_raw_base64() -> None:
    # Synthetic fragment containing Base64 encoded token
    # R0VUU0ZMQUd7cHljX2Jhc2U2NF9jb25zdH0= -> GETSFLAG{pyc_base64_const}
    dummy_pyc = (
        b"\x6f\r\r\n\x00\x00\x00\x00"
        b"R0VUU0ZMQUd7cHljX2Jhc2U2NF9jb25zdH0="
        b"\x00\x00"
    )
    extracted = extract_pyc_constants_raw(dummy_pyc)
    assert "GETSFLAG{pyc_base64_const}" in extracted


def test_extract_pyc_marshal_cross_version_variants() -> None:
    import struct
    from ctf_toolkit.forensics.pyc_decompile import solve_pyc_byte_transform
    from ctf_toolkit.triage.dispatcher import AutoTriageDispatcher
    import tempfile
    from pathlib import Path

    # 1. Base64 preceded by marshal length prefix '$' (0x24)
    prefixed = b"\x6f\r\r\n" + b"\x00" * 12 + b"Nz$R0VUU0ZMQUd7cHljX2Jhc2U2NF9jb25zdH0="
    assert "GETSFLAG{pyc_base64_const}" in extract_pyc_constants_raw(prefixed)

    # 2. Python 3.10-style FLAG_REF (0xe9) + TYPE_REF (0x72) XORed integer tuple
    flag_bytes = b"GETSFLAG{pyc_ref_ok}"
    xor_key = 0x2A
    # Build minimal Python 3.10 code object with co_consts = (0, None, (<xored ints with refs>))
    refs_body = bytearray()
    # refs[0] = code_obj (0xe3)
    refs_body.extend(b"\xe3" + b"\x00" * 24)
    refs_body.extend(b"s\x02\x00\x00\x00d\x00")  # co_code (no FLAG_REF)
    refs_body.extend(b")\x03")  # co_consts tuple of len 3
    refs_body.extend(b"\xe9\x00\x00\x00\x00")  # refs[1] = 0
    refs_body.extend(b"N")  # None
    refs_body.extend(b")" + bytes([len(flag_bytes)]))
    seen: dict[int, int] = {}
    next_ref = 2
    for b in flag_bytes:
        enc = b ^ xor_key
        if enc in seen:
            refs_body.extend(b"r" + struct.pack("<I", seen[enc]))
        else:
            seen[enc] = next_ref
            next_ref += 1
            refs_body.extend(b"\xe9" + struct.pack("<i", enc))
    # Remaining code object fields: names, varnames, freevars, cellvars, filename, name, firstlineno, lnotab
    refs_body.extend(b")\x00)\x00)\x00)\x00z\x04t.pyz\x01m\x01\x00\x00\x00s\x00\x00\x00\x00")
    pyc_blob = b"\x6f\r\r\n" + b"\x00" * 12 + bytes(refs_body)

    solved = solve_pyc_byte_transform(pyc_blob)
    assert any("GETSFLAG{pyc_ref_ok}" in s for s in solved)

    with tempfile.NamedTemporaryFile(delete=False, suffix=".pyc") as tf:
        tf.write(pyc_blob)
        tf_path = Path(tf.name)
    try:
        disp = AutoTriageDispatcher.dispatch_file(tf_path)
        assert "PYC_Bytecode_Specialist" in disp["dispatched_specialists"]
        assert "GETSFLAG{pyc_ref_ok}" in disp["flags_found"]
    finally:
        tf_path.unlink(missing_ok=True)
