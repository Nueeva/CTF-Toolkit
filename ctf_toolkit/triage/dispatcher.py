from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from ctf_toolkit.triage.analyzer import triage_data
from ctf_toolkit.utils.flag_manager import get_flag_manager


class AutoTriageDispatcher:
    """
    Automated File Type Dispatcher & Specialist Router for CTF Challenges:
    - .jpg / .jpeg: EXIF metadata, Steghide/Jsteg check, JPEG comments, trailing PK/GZIP
    - .png: IHDR chunk CRC check, zTXt/tEXt/iTXt chunk strings, LSB RGB bitplanes
    - .gif: Frame duration stego, frame comments, palette analysis, scanline bits
    - .pcap / .pcapng: TCP reassembly, HTTP credentials, DNS exfiltration tunnels, ICMP payloads
    - .zip / .tar / .gz / .7z: Header integrity repair, nested archive unzipping, trailing payload carving
    - .pdf / .docx / .xlsx: Hidden comments, vanishing white-text, embedded VBA macros, revision tracking
    - .wav / .mp3: Audio LSB, DTMF tone detection, CW Morse code audio decoding
    - .elf / .exe: Checksec, architecture detection, ROP gadgets, binary string extraction
    """

    @staticmethod
    def dispatch_file(filepath: str | Path) -> dict[str, Any]:
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Target file not found: {path}")

        data = path.read_bytes()
        ext = path.suffix.lower()
        fname = path.name

        res: dict[str, Any] = {
            "filename": fname,
            "extension": ext,
            "size": len(data),
            "dispatched_specialists": [],
            "extracted_findings": {},
            "flags_found": [],
        }

        # 1. Base Triage Analysis (Entropy, Magic Bytes, IoC)
        triage_rep = triage_data(data, target_label=fname)
        res["triage_summary"] = {
            "magic_type": triage_rep.magic_type,
            "category_hint": triage_rep.category_hint,
            "entropy": triage_rep.entropy,
            "ioc": triage_rep.ioc,
        }

        # Check for immediate flags in raw data (cap multi-MB ELF scan to avoid multi-second decoding overhead)
        flag_scan_slice = data[:262144] if (data.startswith(b"\x7fELF") and len(data) > 524288) else data
        flags = get_flag_manager().extract_flags(flag_scan_slice)
        if flags:
            res["flags_found"].extend([f["flag"] for f in flags])

        # 2. Specialized Format Handlers (Based on Extension & Magic Bytes)
        is_jpeg = ext in (".jpg", ".jpeg") or data.startswith(b"\xff\xd8\xff")
        is_png = ext == ".png" or data.startswith(b"\x89PNG\r\n\x1a\n")
        is_gif = ext == ".gif" or data.startswith((b"GIF87a", b"GIF89a"))
        is_pcap = ext in (".pcap", ".pcapng", ".cap") or data.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"))
        is_zip = ext in (".zip", ".jar", ".apk") or data.startswith(b"PK\x03\x04")
        is_tar_gz = ext in (".tar", ".gz", ".tgz") or data.startswith((b"\x1f\x8b", b"ustar"))
        is_office = ext in (".docx", ".xlsx", ".docm", ".xlsm", ".pdf") or (data.startswith(b"PK\x03\x04") and (b"word/" in data or b"xl/" in data)) or data.startswith(b"%PDF")
        is_audio = ext in (".wav", ".mp3", ".flac") or data.startswith((b"RIFF", b"ID3"))
        is_elf = ext in (".elf", "", ".bin") and data.startswith(b"\x7fELF")
        is_class = ext == ".class" or data.startswith(b"\xca\xfe\xba\xbe")
        is_script = ext in (".py", ".js", ".sh", ".bash", ".pl", ".tcl", ".rb", ".php")
        is_sqlite = ext in (".db", ".sqlite", ".sqlite3") or data.startswith(b"SQLite format 3\x00")
        is_struct_bin = is_sqlite or ext in (".msgpack", ".cbor", ".pb", ".der", ".plist", ".bplist")
        is_blockchain = ext in (".sol", ".hex") or (
            ext == ".json" and (b'"storage"' in data[:4096] or b'"0x' in data[:4096])
        )

        # --- Handler A: JPEG Forensic Specialist ---
        if is_jpeg:
            res["dispatched_specialists"].append("JPEG_Specialist")
            try:
                from ctf_toolkit.forensics.jpeg_tools import extract_jpeg_comments, repair_jpeg_header
                from ctf_toolkit.forensics.image_channels import decode_qr_image
                comments = extract_jpeg_comments(data)
                res["extracted_findings"]["jpeg_comments"] = comments
                for c in comments:
                    fl = get_flag_manager().extract_flags(c)
                    if fl:
                        res["flags_found"].extend([f["flag"] for f in fl])
                qr_vals = decode_qr_image(data)
                if qr_vals:
                    res["extracted_findings"]["qr_decoded"] = qr_vals
                    for qv in qr_vals:
                        qfl = get_flag_manager().extract_flags(qv)
                        if qfl:
                            res["flags_found"].extend([f["flag"] for f in qfl])
            except Exception as e:
                res["extracted_findings"]["jpeg_error"] = str(e)

        # --- Handler B: PNG Stego & Chunk Specialist ---
        if is_png:
            res["dispatched_specialists"].append("PNG_Specialist")
            try:
                from ctf_toolkit.forensics.png_tools import extract_png_text_chunks, repair_png_dimensions_from_crc
                from ctf_toolkit.forensics.image_channels import decode_qr_image, extract_png_trailing_bytes
                from ctf_toolkit.forensics.image_stego import extract_all_bit_planes
                from ctf_toolkit.forensics.carve import _ASCII_RUN_RE, transform_candidates
                try:
                    repaired_png, rec_w, rec_h = repair_png_dimensions_from_crc(data, max_dim=2048)
                    res["extracted_findings"]["png_ihdr_dimensions"] = {"width": rec_w, "height": rec_h, "crc_repaired": repaired_png != data}
                except Exception:
                    pass
                chunks = extract_png_text_chunks(data)
                trailing = extract_png_trailing_bytes(data)
                res["extracted_findings"]["png_text_chunks"] = chunks
                if isinstance(chunks, dict):
                    for chunk_val in chunks.values():
                        cfl = get_flag_manager().extract_flags(str(chunk_val))
                        if cfl:
                            res["flags_found"].extend([f["flag"] for f in cfl])
                if trailing:
                    res["extracted_findings"]["png_trailing_bytes_size"] = len(trailing)
                    tr_fl = get_flag_manager().extract_flags(trailing)
                    if tr_fl:
                        res["flags_found"].extend([f["flag"] for f in tr_fl])

                # Decode embedded/tilted/tight/split-channel QR codes only when dimensions can hold >=21x21 QR
                import struct as _struct
                png_w, png_h = (0, 0)
                if len(data) >= 24 and data[12:16] == b"IHDR":
                    png_w, png_h = _struct.unpack_from(">II", data, 16)
                if png_w == 0 or min(png_w, png_h) >= 21:
                    qr_vals = decode_qr_image(data)
                    if qr_vals:
                        res["extracted_findings"]["qr_decoded"] = qr_vals
                        for qv in qr_vals:
                            qfl = get_flag_manager().extract_flags(qv)
                            if qfl:
                                res["flags_found"].extend([f["flag"] for f in qfl])

                if not res["flags_found"]:
                    # Exhaustive bit-plane and channel extraction (RGB, direct channels, strips, R0..A7)
                    planes = extract_all_bit_planes(data)
                    for pname, pdata in planes.items():
                        pfl = get_flag_manager().extract_flags(pdata[:8192])
                        if pfl:
                            res["flags_found"].extend([f["flag"] for f in pfl])
                            break
                        # Skip regex transform sweeps on binary noise planes without printable ASCII runs
                        sample = pdata[:2048]
                        if _ASCII_RUN_RE.search(sample):
                            ptext = sample.decode("latin-1", errors="ignore")
                            for _tname, tval in transform_candidates(ptext):
                                tfl = get_flag_manager().extract_flags(tval)
                                if tfl:
                                    res["flags_found"].extend([f["flag"] for f in tfl])
                                    break
                        if res["flags_found"]:
                            break
                        if pname.endswith(("0", "1", "2", "3")):
                            for k in (90, 170):
                                xored = bytes(b ^ k for b in pdata[:128])
                                x_fl = get_flag_manager().extract_flags(xored)
                                if x_fl:
                                    res["flags_found"].extend([f["flag"] for f in x_fl])
                                    break
                        if res["flags_found"]:
                            break
            except Exception as e:
                res["extracted_findings"]["png_error"] = str(e)

        # --- Handler C: GIF Animation & Palette Specialist ---
        if is_gif:
            res["dispatched_specialists"].append("GIF_Specialist")
            try:
                from ctf_toolkit.forensics.image_channels import extract_gif_frame_palettes_and_comments
                from ctf_toolkit.forensics.image_stego import extract_gif_stego_payloads
                gif_info = extract_gif_frame_palettes_and_comments(data)
                res["extracted_findings"]["gif_analysis"] = gif_info
                # Run full GIF frame stego analysis
                gif_strings = extract_gif_stego_payloads(data)
                for s in gif_strings:
                    gfl = get_flag_manager().extract_flags(s)
                    if gfl:
                        res["flags_found"].extend([f["flag"] for f in gfl])
            except Exception as e:
                res["extracted_findings"]["gif_error"] = str(e)

        # --- Handler D: PCAP Network Traffic Specialist ---
        if is_pcap:
            res["dispatched_specialists"].append("PCAP_Network_Specialist")
            try:
                from ctf_toolkit.forensics.pcap_extract import extract_http_basic_auth, repair_pcap_header
                from ctf_toolkit.forensics.network_artifacts import assemble_icmp_echo_payloads, extract_dns_hex_subdomains
                from ctf_toolkit.forensics.log_pcap_analyzer import analyze_pcap_streams
                from ctf_toolkit.forensics.usb_hid import decode_usb_hid_pcap
                auths = extract_http_basic_auth(data)
                icmp = assemble_icmp_echo_payloads(data)
                dns_hex = extract_dns_hex_subdomains(data)
                res["extracted_findings"]["http_auths"] = auths
                if icmp:
                    res["extracted_findings"]["icmp_assembled_size"] = len(icmp)
                    ic_fl = get_flag_manager().extract_flags(icmp)
                    if ic_fl:
                        res["flags_found"].extend([f["flag"] for f in ic_fl])
                if dns_hex:
                    res["extracted_findings"]["dns_hex_size"] = len(dns_hex)
                    dns_fl = get_flag_manager().extract_flags(dns_hex)
                    if dns_fl:
                        res["flags_found"].extend([f["flag"] for f in dns_fl])

                try:
                    usb_text = decode_usb_hid_pcap(data)
                    if usb_text:
                        res["extracted_findings"]["usb_hid_keystrokes"] = usb_text
                        usb_fl = get_flag_manager().extract_flags(usb_text)
                        if usb_fl:
                            res["flags_found"].extend([f["flag"] for f in usb_fl])
                except Exception:
                    pass

                # Deep stream and tunnel parser
                pcap_strings = analyze_pcap_streams(data)
                for ps in pcap_strings:
                    ps_fl = get_flag_manager().extract_flags(ps)
                    if ps_fl:
                        res["flags_found"].extend([f["flag"] for f in ps_fl])
            except Exception as e:
                res["extracted_findings"]["pcap_error"] = str(e)

        # --- Handler E: Archive & Polyglot Specialist ---
        if is_zip or is_tar_gz:
            res["dispatched_specialists"].append("Archive_Specialist")
            try:
                import zipfile, io
                if is_zip and zipfile.is_zipfile(io.BytesIO(data)):
                    with zipfile.ZipFile(io.BytesIO(data)) as zf:
                        namelist = zf.namelist()
                        res["extracted_findings"]["archive_files"] = namelist
                        for zfname in namelist:
                            if not zfname.endswith("/"):
                                try:
                                    content = zf.read(zfname)
                                    zf_fl = get_flag_manager().extract_flags(content)
                                    if zf_fl:
                                        res["flags_found"].extend([f["flag"] for f in zf_fl])
                                except RuntimeError:
                                    # Password protected zip! Try cracking with top common wordlist
                                    from ctf_toolkit.forensics.carve import crack_zip_file
                                    cracked_flags = crack_zip_file(data)
                                    if cracked_flags:
                                        res["flags_found"].extend(cracked_flags)
            except Exception as e:
                res["extracted_findings"]["archive_error"] = str(e)

        # --- Handler F: Office & Document Specialist ---
        if is_office:
            res["dispatched_specialists"].append("Document_Specialist")
            meta_blob = []
            try:
                if ext == ".pdf" or data.startswith(b"%PDF"):
                    from ctf_toolkit.forensics.pdf_tools import (
                        extract_pdf_decompressed_streams,
                        extract_pdf_metadata,
                        scan_pdf_raw_objects,
                    )
                    meta = extract_pdf_metadata(data)
                    res["extracted_findings"]["pdf_meta"] = meta
                    if isinstance(meta, dict):
                        meta_blob.extend(str(v) for v in meta.values())
                    meta_blob.extend(scan_pdf_raw_objects(data))
                    for st in extract_pdf_decompressed_streams(data):
                        meta_blob.append(st.decode("latin-1", errors="ignore"))
                elif ext in (".docx", ".docm"):
                    from ctf_toolkit.forensics.docx_tools import (
                        extract_docx_comments,
                        extract_docx_embeddings,
                        extract_docx_hidden_vanish,
                        extract_docx_metadata,
                        extract_docx_tracked_revisions,
                    )
                    from ctf_toolkit.forensics.xlsx_tools import extract_ooxml_vba_strings
                    meta = extract_docx_metadata(data)
                    res["extracted_findings"]["docx_meta"] = meta
                    if isinstance(meta, dict):
                        meta_blob.extend(str(v) for v in meta.values())
                    meta_blob.extend(extract_docx_hidden_vanish(data))
                    meta_blob.extend(extract_docx_comments(data))
                    revs = extract_docx_tracked_revisions(data)
                    meta_blob.extend(revs.get("ins", []))
                    meta_blob.extend(revs.get("del", []))
                    for emb in extract_docx_embeddings(data).values():
                        meta_blob.append(emb.decode("latin-1", errors="ignore"))
                    meta_blob.extend(extract_ooxml_vba_strings(data))
                elif ext in (".xlsx", ".xlsm"):
                    from ctf_toolkit.forensics.xlsx_tools import (
                        extract_ooxml_vba_strings,
                        extract_xlsx_cell_comments,
                        extract_xlsx_hidden_sheets,
                        extract_xlsx_metadata,
                    )
                    meta = extract_xlsx_metadata(data)
                    res["extracted_findings"]["xlsx_meta"] = meta
                    if isinstance(meta, dict):
                        meta_blob.extend(str(v) for v in meta.values())
                    meta_blob.extend(extract_xlsx_hidden_sheets(data))
                    meta_blob.extend(extract_xlsx_cell_comments(data))
                    meta_blob.extend(extract_ooxml_vba_strings(data))
                # Scan every metadata and hidden document value for embedded flag strings
                for val in meta_blob:
                    fl = get_flag_manager().extract_flags(val)
                    if fl:
                        res["flags_found"].extend([f["flag"] for f in fl])
            except Exception as e:
                res["extracted_findings"]["document_error"] = str(e)

        # --- Handler G: Audio Waveform Specialist ---
        if is_audio:
            res["dispatched_specialists"].append("Audio_Specialist")
            try:
                from ctf_toolkit.forensics.audio_codecs import auto_decode, load_wav
                from ctf_toolkit.forensics.audio_tools import auto_audio_solve
                samples, srate = load_wav(data)
                channels = dict(auto_audio_solve(data))
                channels.update(auto_decode(samples, srate))
                # legacy PCM-LSB channels carry flag text in raw bytes
                for k in ("pcm_lsb_msb", "pcm_lsb_lsb"):
                    if k in channels:
                        channels[k] = str(channels[k])[:4096]
                summary = {}
                for cname, payload in channels.items():
                    text = str(payload)
                    summary[cname] = text[:160]
                    fl = get_flag_manager().extract_flags(text)
                    if fl:
                        res["flags_found"].extend([f["flag"] for f in fl])
                res["extracted_findings"]["audio_channels"] = summary
            except Exception as e:
                res["extracted_findings"]["audio_error"] = str(e)

        # --- Handler I: ELF & Binary Triage Specialist (Checksec / Stack Strings / Static Reversing) ---
        if is_elf:
            res["dispatched_specialists"].append("ELF_Pwn_Specialist")
            try:
                from ctf_toolkit.pwn.checksec import checksec, generate_pwntools_script
                from ctf_toolkit.reversing.stack_strings import _solve_elf_static_flags
                sec_info = checksec(data)
                res["extracted_findings"]["elf_checksec"] = sec_info
                res["extracted_findings"]["pwntools_template"] = generate_pwntools_script(sec_info, binary_name=fname)
                elf_flags = _solve_elf_static_flags(data, get_flag_manager().extract_flags)
                if elf_flags:
                    res["flags_found"].extend(elf_flags)
            except Exception as e:
                res["extracted_findings"]["elf_error"] = str(e)

        # --- Handler I2: Script & JVM Class Deobfuscation Specialist ---
        if is_class or is_script:
            res["dispatched_specialists"].append("Script_Reversing_Specialist")
            try:
                from ctf_toolkit.reversing.transforms import deobfuscate_script_source, extract_java_class_strings
                cands = extract_java_class_strings(data) if is_class else deobfuscate_script_source(data.decode("utf-8", errors="ignore"))
                for cand in cands:
                    cfl = get_flag_manager().extract_flags(cand)
                    if cfl:
                        res["flags_found"].extend([f["flag"] for f in cfl])
            except Exception as e:
                res["extracted_findings"]["script_reversing_error"] = str(e)

        # --- Handler J: PYC Bytecode Constants Specialist ---
        if ext == ".pyc":
            res["dispatched_specialists"].append("PYC_Bytecode_Specialist")
            try:
                from ctf_toolkit.forensics.pyc_decompile import solve_pyc_byte_transform
                consts = solve_pyc_byte_transform(data)
                res["extracted_findings"]["pyc_constants_count"] = len(consts)
                for item in consts:
                    pfl = get_flag_manager().extract_flags(item)
                    if pfl:
                        res["flags_found"].extend([f["flag"] for f in pfl])
            except Exception as e:
                res["extracted_findings"]["pyc_error"] = str(e)

        # --- Handler J2: Structured Binary & SQLite Specialist ---
        if is_struct_bin:
            res["dispatched_specialists"].append("Structured_Binary_Specialist")
            try:
                sb_texts: list[str] = []
                if is_sqlite:
                    import sqlite3
                    from contextlib import closing
                    with closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as conn:
                        cur = conn.cursor()
                        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                        for tbl in tables[:32]:
                            rows = cur.execute(f'SELECT * FROM "{tbl.replace(chr(34), "")}" LIMIT 200').fetchall()
                            for row in rows:
                                sb_texts.append(" ".join(str(cell) for cell in row if cell is not None))
                else:
                    from ctf_toolkit.osint_misc.binary_formats import (
                        decode_cbor_raw,
                        decode_msgpack_raw,
                        decode_protobuf_raw,
                        parse_asn1_der_strings,
                        parse_bplist_strings,
                    )
                    if ext == ".msgpack":
                        sb_texts.append(str(decode_msgpack_raw(data)))
                    elif ext == ".cbor":
                        sb_texts.append(str(decode_cbor_raw(data)))
                    elif ext == ".pb":
                        sb_texts.append(str(decode_protobuf_raw(data)))
                    elif ext == ".der":
                        sb_texts.extend(parse_asn1_der_strings(data))
                    elif ext in (".plist", ".bplist"):
                        sb_texts.extend(parse_bplist_strings(data))
                for txt_item in sb_texts:
                    sfl = get_flag_manager().extract_flags(txt_item)
                    if sfl:
                        res["flags_found"].extend([f["flag"] for f in sfl])
            except Exception as e:
                res["extracted_findings"]["struct_bin_error"] = str(e)

        # --- Handler J3: Blockchain EVM & Solidity Storage Specialist ---
        if is_blockchain:
            res["dispatched_specialists"].append("Blockchain_EVM_Specialist")
            try:
                import re as _re
                from ctf_toolkit.blockchain.storage import decode_storage_slot_string
                txt_bc = data.decode("utf-8", errors="ignore")
                for hx_m in _re.finditer(r"0x([0-9a-fA-F]{16,256})", txt_bc):
                    hx_val = hx_m.group(1)
                    if len(hx_val) % 2 == 0:
                        raw_b = bytes.fromhex(hx_val)
                        bfl = get_flag_manager().extract_flags(raw_b)
                        if bfl:
                            res["flags_found"].extend([f["flag"] for f in bfl])
                        if len(hx_val) == 64:
                            slot_s = decode_storage_slot_string("0x" + hx_val)
                            if slot_s:
                                sfl = get_flag_manager().extract_flags(slot_s)
                                if sfl:
                                    res["flags_found"].extend([f["flag"] for f in sfl])
                # Also extract from sibling storage/bytecode dump when inspecting a standalone .sol file
                if ext == ".sol" and not res["flags_found"]:
                    for sib_name in ("storage_dump.json", "runtime.hex", "calldata.txt"):
                        sib = path.parent / sib_name
                        if sib.is_file() and sib != path:
                            sib_res = AutoTriageDispatcher.dispatch_file(sib)
                            res["flags_found"].extend(sib_res.get("flags_found", []))
            except Exception as e:
                res["extracted_findings"]["blockchain_error"] = str(e)

        # --- Handler K: Raw Compressed / Esolang / Text Artifact Specialist ---
        if not is_office and not is_png and not is_jpeg and not is_gif and not is_pcap and not is_zip and not is_elf and not is_class:
            try:
                from ctf_toolkit.forensics.carve import decompress_any
                decompressed = decompress_any(data)
                if decompressed and len(decompressed) >= 4:
                    dfl = get_flag_manager().extract_flags(decompressed)
                    if dfl or ext in (".zlib", ".gz", ".bz2", ".xz"):
                        res["dispatched_specialists"].append("Compression_Specialist")
                        res["flags_found"].extend([f["flag"] for f in dfl])
            except Exception:
                pass
            if ext in (
                ".bf", ".ook", ".bf93", ".ws", ".df", ".txt", ".uu", ".qp", ".b32", ".b45", ".b58",
                ".a85", ".b85", ".hex", ".json", ".ns", ".bencode", ".torrent", ".eml", ".html",
                ".xml", ".toml", ".yaml", ".yml", ".csv", ".jsonl", ".re",
            ) or len(data) <= 16384:
                try:
                    from ctf_toolkit.utils.ctf_auto_solver import solve_challenge_text
                    text_sample = data.decode("utf-8", errors="ignore")
                    if ext == ".bf93":
                        from ctf_toolkit.osint_misc.esolang import befunge93_eval, befunge_extract_strings
                        out_bf = befunge93_eval(text_sample) or befunge_extract_strings(text_sample)
                        if out_bf:
                            res["dispatched_specialists"].append("Esolang_Specialist")
                            res["extracted_findings"]["decoded_text"] = out_bf
                            res["flags_found"].extend([f["flag"] for f in get_flag_manager().extract_flags(out_bf)])
                    elif ext == ".ws":
                        from ctf_toolkit.osint_misc.esolang import whitespace_eval
                        out_ws = whitespace_eval(text_sample)
                        if out_ws:
                            res["dispatched_specialists"].append("Esolang_Specialist")
                            res["extracted_findings"]["decoded_text"] = out_ws
                            res["flags_found"].extend([f["flag"] for f in get_flag_manager().extract_flags(out_ws)])
                    elif ext == ".df":
                        from ctf_toolkit.osint_misc.esolang import deadfish_eval
                        out_df = deadfish_eval(text_sample)
                        if out_df:
                            res["dispatched_specialists"].append("Esolang_Specialist")
                            res["extracted_findings"]["decoded_text"] = out_df
                            res["flags_found"].extend([f["flag"] for f in get_flag_manager().extract_flags(out_df)])
                    elif text_sample.strip():
                        solved_txt = solve_challenge_text(text_sample)
                        if solved_txt:
                            res["extracted_findings"]["decoded_text"] = solved_txt
                            s_fl = get_flag_manager().extract_flags(solved_txt)
                            if s_fl:
                                res["dispatched_specialists"].append("Text_AutoSolver_Specialist")
                                res["flags_found"].extend([f["flag"] for f in s_fl])
                except Exception:
                    pass

        # --- Handler H: Universal Carve & Transform Pass ---
        # Skip expensive recursive re-carving when format specialists already extracted confirmed flags.
        if (is_office or is_elf or is_png or is_blockchain or is_struct_bin or is_class or is_script) and res["flags_found"]:
            res["flags_found"] = list(dict.fromkeys(res["flags_found"]))
            return res

        # Any specimen may hide the flag inside an appended archive, a base64
        # metadata blob, a hex log line or a rot13 comment. Carve every embedded
        # container, unpack it, then run every reversible transform over the
        # plain text before giving up.
        try:
            from ctf_toolkit.forensics.carve import carve_and_expand, transform_candidates
            from ctf_toolkit.forensics.log_pcap_analyzer import analyze_log_artifacts

            # Run specialized log analyzer only on text-like payloads (avoid regex scans on 2MB+ ELF binaries)
            if not is_elf and len(data) <= 262144:
                log_strings = analyze_log_artifacts(data.decode("latin-1", errors="ignore"))
                for ls in log_strings:
                    ls_fl = get_flag_manager().extract_flags(ls)
                    if ls_fl:
                        res["flags_found"].extend([f["flag"] for f in ls_fl])
            carved = carve_and_expand(data, depth=2) if len(data) <= 1_048_576 else []
            if carved:
                res["dispatched_specialists"].append("Carve_Engine")
            max_self = 65536 if is_elf else 262144
            self_blob = data[:max_self] if len(data) > max_self else data
            carriers = [("self", self_blob)] + carved
            # image/document metadata strings are carriers too
            for key, val in list(res["extracted_findings"].items()):
                if isinstance(val, (str, bytes)):
                    carriers.append((f"meta:{key}", val if isinstance(val, bytes) else val.encode("latin-1", "ignore")))
                elif isinstance(val, dict):
                    for k2, v2 in val.items():
                        if isinstance(v2, (str, bytes)):
                            carriers.append((f"meta:{key}.{k2}", v2 if isinstance(v2, bytes) else v2.encode("latin-1", "ignore")))
            seen = 0
            for name, blob in carriers[:60]:
                text = blob.decode("latin-1", errors="ignore")
                for tname, ttext in transform_candidates(text):
                    seen += 1
                    fl = get_flag_manager().extract_flags(ttext)
                    if fl:
                        res["flags_found"].extend([f["flag"] for f in fl])
                        res["extracted_findings"].setdefault("carve_hits", []).append(
                            {"carrier": name, "transform": tname}
                        )
                fl = get_flag_manager().extract_flags(text)
                if fl:
                    res["flags_found"].extend([f["flag"] for f in fl])
            res["extracted_findings"]["carve_carriers"] = len(carriers)
            res["extracted_findings"]["carve_transforms"] = seen
        except Exception as e:
            res["extracted_findings"]["carve_error"] = str(e)

        # Deduplicate discovered flags
        res["flags_found"] = list(dict.fromkeys(res["flags_found"]))
        return res
