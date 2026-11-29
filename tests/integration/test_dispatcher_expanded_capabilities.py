"""Behavioral tests for expanded dispatcher specialists: QR/Image strips, Esolang VM, SQLite, Blockchain, and Recipes."""
from __future__ import annotations

import io
import sqlite3
import tempfile
from pathlib import Path

import numpy as np
from PIL import Image

from ctf_toolkit.osint_misc.esolang import befunge93_eval
from ctf_toolkit.pipeline import run_recipe
from ctf_toolkit.triage.dispatcher import AutoTriageDispatcher


def test_png_rgb_direct_channels_and_column8_strips() -> None:
    # 1. RGB sequential raw pixels
    msg = b"GETSFLAG{rgb_direct_ok}\x00"
    arr = np.frombuffer(msg, dtype=np.uint8).reshape(1, len(msg) // 3, 3)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tf1:
        Image.fromarray(arr, mode="RGB").save(tf1.name, format="PNG")
        p1 = Path(tf1.name)
    try:
        res1 = AutoTriageDispatcher.dispatch_file(p1)
        assert "PNG_Specialist" in res1["dispatched_specialists"]
        assert "GETSFLAG{rgb_direct_ok}" in res1["flags_found"]
    finally:
        p1.unlink(missing_ok=True)

    # 2. 8-pixel-tall monochrome column bitmap (MSB bit-per-row)
    banner_msg = b"GETSFLAG{col8_ok}"
    strip = np.zeros((8, len(banner_msg)), dtype=np.uint8)
    for col, bv in enumerate(banner_msg):
        for row in range(8):
            strip[row, col] = 255 if ((bv >> (7 - row)) & 1) else 0
    with tempfile.NamedTemporaryFile(delete=False, suffix=".png") as tf2:
        Image.fromarray(strip, mode="L").save(tf2.name, format="PNG")
        p2 = Path(tf2.name)
    try:
        res2 = AutoTriageDispatcher.dispatch_file(p2)
        assert "GETSFLAG{col8_ok}" in res2["flags_found"]
    finally:
        p2.unlink(missing_ok=True)


def test_befunge93_eval_and_esolang_sqlite_blockchain_dispatch() -> None:
    bf93_prog = '"}ko_egnfeb{GALFSTEG",' + ("," * 18) + '@'
    assert befunge93_eval(bf93_prog) == "GETSFLAG{befnge_ok}"

    with tempfile.TemporaryDirectory() as tmpdir:
        td = Path(tmpdir)

        # Befunge-93 file dispatch
        f_bf = td / "field.bf93"
        f_bf.write_text(bf93_prog, encoding="utf-8")
        res_bf = AutoTriageDispatcher.dispatch_file(f_bf)
        assert "Esolang_Specialist" in res_bf["dispatched_specialists"]
        assert "GETSFLAG{befnge_ok}" in res_bf["flags_found"]

        # SQLite database dispatch
        f_db = td / "app.db"
        from contextlib import closing
        with closing(sqlite3.connect(str(f_db))) as conn:
            conn.execute("CREATE TABLE secrets (id INTEGER PRIMARY KEY, val TEXT)")
            conn.execute("INSERT INTO secrets (val) VALUES ('GETSFLAG{sqlite_ok}')")
            conn.commit()
        res_db = AutoTriageDispatcher.dispatch_file(f_db)
        assert "Structured_Binary_Specialist" in res_db["dispatched_specialists"]
        assert "GETSFLAG{sqlite_ok}" in res_db["flags_found"]

        # Blockchain .sol with sibling storage_dump.json
        sol = td / "contract.sol"
        sol.write_text("// SPDX-License-Identifier: MIT\ncontract C { string private s; }", encoding="utf-8")
        dump = td / "storage_dump.json"
        raw_slot = "0x" + b"GETSFLAG{sol_slot_ok}".hex().ljust(62, "0") + f"{len(b'GETSFLAG{sol_slot_ok}') * 2:02x}"
        dump.write_text('{"0x1234": {"storage": {"0x01": "' + raw_slot + '"}}}', encoding="utf-8")
        res_sol = AutoTriageDispatcher.dispatch_file(sol)
        assert "Blockchain_EVM_Specialist" in res_sol["dispatched_specialists"]
        assert "GETSFLAG{sol_slot_ok}" in res_sol["flags_found"]


def test_recipe_pipeline_b45d_b58d_uud() -> None:
    from ctf_toolkit.crypto.classical import base45_encode, base58_encode

    assert run_recipe("b45d", base45_encode(b"GETSFLAG{rcp45}")) == b"GETSFLAG{rcp45}"
    assert run_recipe("b58d", base58_encode(b"GETSFLAG{rcp58}")) == b"GETSFLAG{rcp58}"
    uu_sample = "begin 644 s.txt\n/1T544T9,04=[=75?;VM]\n`\nend\n"
    assert run_recipe("uud", uu_sample) == b"GETSFLAG{uu_ok}"
