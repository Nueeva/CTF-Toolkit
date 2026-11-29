"""End-to-end validation of advanced auto-solver & crypto-solver capabilities:
- LFSR / Berlekamp-Massey bitstream challenges
- Diffie-Hellman with smooth p-1 discrete log (Pohlig-Hellman & BSGS)
- Smart's attack on anomalous elliptic curves
- Coppersmith's stereotyped message RSA recovery
- Hash Length Extension automated forgery
- CRC32 target forgery automated detection
"""

from __future__ import annotations

import hashlib
import zlib
import pytest

from ctf_toolkit.crypto.auto_solver import solve_crypto_task
from ctf_toolkit.crypto.dlog_engine import EllipticCurve, ECPoint
from ctf_toolkit.crypto.lfsr import lfsr_generate, bits_to_bytes


def test_auto_solve_lfsr_stream_cipher():
    taps = [1, 1, 0, 0, 1]  # x^4 + x^3 + 1
    flag = b"GETSFLAG{lfsr_auto_solved_1337}"
    bits_gen = lfsr_generate([1, 0, 1, 1], taps, len(flag) * 8 + 32)
    ks = bits_to_bytes(bits_gen)
    ct = bytes(f ^ k for f, k in zip(flag, ks[:len(flag)]))
    leak_bits = "".join(str(b) for b in bits_gen[:32])

    prompt = f"""
    [Crypto] LFSR Keystream recovery
    Observed bits: {leak_bits}
    Ciphertext (hex): {ct.hex()}
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{lfsr_auto_solved_1337}"


def test_auto_solve_dh_pohlig_hellman():
    p = 120121  # p-1 is 2^3*3*5*7*11*13 smooth
    g = 29
    a_priv = 98765
    A = pow(g, a_priv, p)
    B = pow(g, 4321, p)
    s = pow(B, a_priv, p)

    prompt = f"""
    Diffie-Hellman Key Exchange with smooth order:
    p = {p}
    g = {g}
    A = {A}
    B = {B}
    """
    sol = solve_crypto_task(prompt)
    assert sol == f"GETSFLAG{{{s}}}"


def test_auto_solve_dh_bsgs_small_prime():
    p = 1000003
    g = 2
    a_priv = 12345
    A = pow(g, a_priv, p)
    B = pow(g, 54321, p)
    s = pow(B, a_priv, p)

    prompt = f"DH Challenge: p = {p}, g = {g}, A = {A}, B = {B}"
    sol = solve_crypto_task(prompt)
    assert sol == f"GETSFLAG{{{s}}}"


def test_auto_solve_ecc_smart_anomalous():
    p = 101
    a = 1
    b = 32
    curve = EllipticCurve(a, b, p)
    pts = [ECPoint(x, y) for x in range(p) for y in range(p) if curve.on_curve(ECPoint(x, y))]
    P = pts[3]
    k_priv = 57
    Q = curve.mul(k_priv, P)

    prompt = f"""
    Elliptic Curve Cryptography on Anomalous Curve:
    y^2 = x^3 + {a}*x + {b} (mod {p})
    P = ({P.x}, {P.y})
    Q = ({Q.x}, {Q.y})
    """
    sol = solve_crypto_task(prompt)
    assert sol == f"GETSFLAG{{{k_priv}}}"


def test_auto_solve_coppersmith_stereotyped():
    import sympy
    p = sympy.nextprime(2**128)
    q = sympy.nextprime(p + 100)
    n = p * q
    e = 3
    flag = b"GETSFLAG{78912}"
    m = int.from_bytes(flag, "big")
    c = pow(m, e, n)

    prompt = f"""
    RSA Stereotyped Challenge:
    n = {n}
    e = {e}
    c = {c}
    known = GETSFLAG{{
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{78912}"


def test_auto_solve_length_extension():
    secret = b"topsecret123"
    msg = b"user=guest"
    app = b"&admin=true"
    leaked = hashlib.sha256(secret + msg).hexdigest()

    prompt = f"""
    Server uses secret-prefix signature: H(secret || msg)
    leaked = {leaked}
    msg = {msg.decode()}
    secret_len = {len(secret)}
    append = {app.decode()}
    """
    sol = solve_crypto_task(prompt)
    from ctf_toolkit.crypto.length_extension import length_extension
    expected_res = length_extension("sha256", len(secret), msg, app, leaked)
    assert sol == f"GETSFLAG{{{expected_res.digest}}}"


def test_auto_solve_crc32_forgery():
    data = b"user=guest&role=user&flag=GETSFLAG{crc32_patch_ok}"
    target = 0xCAFEBABE
    prompt = f"""
    CRC32 collision challenge:
    data = user=guest&role=user&flag=GETSFLAG{{crc32_patch_ok}}
    target = 0x{target:08x}
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{crc32_patch_ok}"


def test_cascade_dag_lfsr_recovery():
    from ctf_toolkit.crypto.cascade import run_cascade
    taps = [1, 1, 0, 0, 1]
    flag = b"GETSFLAG{cascade_lfsr_pass}"
    bits_gen = lfsr_generate([1, 0, 1, 1], taps, len(flag) * 8 + 32)
    ks = bits_to_bytes(bits_gen)
    ct = bytes(f ^ k for f, k in zip(flag, ks[:len(flag)]))
    leak_bits = "".join(str(b) for b in bits_gen[:32])

    report = {
        "plan": ["stream_lfsr"],
        "source": f"lfsr_stream = '{leak_bits}'",
        "output_text": ct.hex(),
        "output_bytes": ct,
        "params": {},
    }
    res = run_cascade(report)
    assert res.ok() is True
    assert res.flag == "GETSFLAG{cascade_lfsr_pass}"
    assert "lfsr-berlekamp-massey[L=4]" in str(res.matched_source)


def test_auto_solve_franklin_reiter():
    import sympy
    from ctf_toolkit.crypto.lks_national_suite import franklin_reiter_related_message

    p = sympy.nextprime(2**256)
    q = sympy.nextprime(p + 100)
    n = p * q
    e = 3

    m1 = int.from_bytes(b"GETSFLAG{franklin_reiter_success}", "big")
    b_diff = 42
    m2 = m1 + b_diff

    c1 = pow(m1, e, n)
    c2 = pow(m2, e, n)

    prompt = f"""
    Franklin-Reiter Related Message Challenge:
    n = {n}
    e = {e}
    c1 = {c1}
    c2 = {c2}
    diff = {b_diff}
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{franklin_reiter_success}"


def test_auto_solve_paillier():
    import sympy
    from ctf_toolkit.crypto.paillier import paillier_encrypt
    p = sympy.nextprime(2**256)
    q = sympy.nextprime(p + 100)
    n = p * q
    m = int.from_bytes(b"GETSFLAG{paillier_homomorphic_ok}", "big")
    c = paillier_encrypt(m, n, r=12345)

    prompt = f"""
    Paillier Public-Key Decryption:
    p = {p}
    q = {q}
    n = {n}
    c = {c}
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{paillier_homomorphic_ok}"


def test_auto_solve_shamir_secret_sharing():
    p = 1000000007
    prompt = f"""
    Shamir's Secret Sharing Scheme:
    p = {p}
    Shares:
    (1, 804207)
    (2, 608414)
    (3, 412621)
    """
    sol = solve_crypto_task(prompt)
    assert sol == "GETSFLAG{1000000}"


def test_auto_solve_bleichenbacher_forge():
    prompt = """
    Bleichenbacher RSA Signature Forgery:
    key_size = 2048
    e = 3
    hash = sha256
    message = admin=true
    """
    sol = solve_crypto_task(prompt)
    assert sol is not None and sol.startswith("GETSFLAG{")


def test_curve_bsgs_general_curve():
    from ctf_toolkit.crypto.dlog_engine import EllipticCurve, ECPoint, ec_bsgs, ec_bsgs_coords

    # Non-anomalous curve y^2 = x^3 + x + 1 over F_23
    c = EllipticCurve(1, 1, 23)
    pts = [ECPoint(x, y) for x in range(23) for y in range(23) if c.on_curve(ECPoint(x, y))]
    P = pts[0]
    n = c.order_naive()
    assert n == 28
    k_priv = 17
    Q = c.mul(k_priv, P)

    recovered = ec_bsgs(c, P, Q, n)
    assert recovered == k_priv
    assert c.mul(recovered, P) == Q

    assert P.x is not None and P.y is not None and Q.x is not None and Q.y is not None
    recovered_coords = ec_bsgs_coords(1, 1, 23, P.x, P.y, Q.x, Q.y, n)
    assert recovered_coords == k_priv


def test_auto_solve_usb_hid_keystrokes():
    # USB capture of flag{usb_typing}
    # 0x09='f', 0x0f='l', 0x04='a', 0x0a='g', 0x2f(shift)='{', 0x18='u', 0x16='s', 0x05='b', 0x30(shift)='}'
    text = """
    USB Traffic capture (tshark capdata):
    00:00:09:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:0f:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:04:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:0a:00:00:00:00:00
    00:00:00:00:00:00:00:00
    02:00:2f:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:18:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:16:00:00:00:00:00
    00:00:00:00:00:00:00:00
    00:00:05:00:00:00:00:00
    00:00:00:00:00:00:00:00
    02:00:30:00:00:00:00:00
    """
    sol = solve_crypto_task(text)
    assert sol == "flag{usb}"


def test_auto_solve_png_ihdr_repair():
    import struct
    import zlib
    true_w, true_h = 1024, 768
    tail = b"\x08\x06\x00\x00\x00"
    payload = struct.pack(">II", true_w, true_h) + tail
    crc = zlib.crc32(b"IHDR" + payload) & 0xFFFFFFFF
    corrupted = struct.pack(">II", true_w, 1) + tail
    png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + corrupted + struct.pack(">I", crc) + b"\x00\x00\x00\x00IEND\xaeB`\x82"

    prompt = f"Corrupted PNG Challenge: {png.hex()}"
    sol = solve_crypto_task(prompt)
    assert sol == f"GETSFLAG{{{true_w}x{true_h}}}"


def test_auto_solve_hnp_ecdsa():
    from ctf_toolkit.utils.math import modinv
    import random
    n = 2147483647
    d_priv = 123456789
    nonce_bits = 10
    X = 1 << nonce_bits
    sigs = []
    for _ in range(8):
        k = random.randint(1, X - 1)
        h = random.randint(1, n - 1)
        r = random.randint(1, n - 1)
        s = (modinv(k, n) * (h + r * d_priv)) % n
        sigs.append((h, r, s))

    prompt = f"""
    HNP Biased Nonce ECDSA Challenge:
    p = {n}
    nonce_bits = {nonce_bits}
    Signatures:
    """ + "\n".join(f"({h}, {r}, {s})" for h, r, s in sigs)

    sol = solve_crypto_task(prompt)
    assert sol == f"GETSFLAG{{{d_priv}}}"


def test_auto_solve_hub_offline_guard_and_evm_hex():
    from ctf_toolkit.crypto.omni_solver import auto_solve_hub

    # Offline guard: URLs inside OSINT/text must NOT trigger outbound web scans unless allow_network=True
    osint_text = "Profile handle @fox_test URL https://192.0.2.1/profile"
    res = auto_solve_hub(osint_text, allow_network=False)
    assert not any("Web Scanner" in s for s in res.get("steps_taken", []))

    # EVM 0x-prefixed ABI calldata flag extraction
    calldata = "0xe12a6d75" + ("00" * 32) + b"GETSFLAG{evm_hex_ok}".hex() + ("00" * 12)
    evm_res = auto_solve_hub(calldata, allow_network=False)
    assert evm_res["flags_found"] and evm_res["flags_found"][0]["flag"] == "GETSFLAG{evm_hex_ok}"


def test_auto_solve_raw_brainfuck_and_rsa_attack_key():
    from ctf_toolkit.crypto.rsa_auto import solve_rsa_auto

    # Raw Brainfuck without explicit 'brainfuck' keyword
    bf = "".join("+" * ord(ch) + ".>" for ch in "FLAG{bf_raw}")
    assert solve_crypto_task(bf) == "FLAG{bf_raw}"

    # Consistent 'attack' key in solve_rsa_auto (ensure m < n)
    p, q, e = 1000000007, 1000000009, 65537
    n = p * q
    m = int.from_bytes(b"FLAG{r}", "big")
    c = pow(m, e, n)
    rsa_res = solve_rsa_auto(n, e, c, allow_network=False)
    assert rsa_res["attack"] in ("small_prime_factor", "fermat", "factor_cascade")
    assert rsa_res["plaintext"] == b"FLAG{r}"


def test_a1z26_and_binary_regex_no_redos():
    import time
    from ctf_toolkit.crypto.auto_decode import auto_decode_layers
    from ctf_toolkit.crypto.cipher_id import identify_cipher_text
    from ctf_toolkit.crypto.encoding import smart_decode

    # Truncated binary string that previously triggered exponential ReDoS in (\d{1,2}[ -/,\.]?)+ and ([01]{7,8}\s*)+
    adversarial_bin = "01000011 01010100 01111011 01110100 01101000 01100101 011100"
    long_digits = "01" * 40 + " 99"
    t0 = time.perf_counter()
    for sample in (adversarial_bin, long_digits):
        identify_cipher_text(sample)
        auto_decode_layers(sample)
        smart_decode(sample)
        solve_crypto_task(sample)
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"Regex/solver took too long ({elapsed:.2f}s)"


def test_auto_solve_labeled_morse_binary_decimal():
    # Header-prefixed Morse, 8-bit binary, and decimal ASCII payloads
    morse_doc = "cipher.txt:\n\n--. . - ... ..-. .-.. .- --. -.--. -- --- .-. ... . -.--.-"
    bin_doc = "cipher.txt:\n\n" + " ".join(f"{ord(c):08b}" for c in "GETSFLAG{bin_ok}")
    dec_doc = "cipher.txt:\n\n" + " ".join(str(ord(c)) for c in "GETSFLAG{dec_ok}")

    assert solve_crypto_task(morse_doc) == "GETSFLAG{MORSE}"
    assert solve_crypto_task(bin_doc) == "GETSFLAG{bin_ok}"
    assert solve_crypto_task(dec_doc) == "GETSFLAG{dec_ok}"


def test_auto_solve_ook_standard_and_inverted():
    from ctf_toolkit.osint_misc.esolang import ook_eval

    # Inverted Ook! encoding (Ook. Ook. = +, Ook! Ook. = .)
    inv_src = " ".join(["Ook. Ook."] * ord("F") + ["Ook! Ook."] + ["Ook. Ook."] * (ord("L") - ord("F")) + ["Ook! Ook."])
    assert ook_eval(inv_src, variant="inverted") == "FL"
    inv_flag = " ".join(
        (["Ook. Ook."] * ord("F") + ["Ook! Ook."])
        + (["Ook. Ook."] * (ord("L") - ord("F")) + ["Ook! Ook."])
        + (["Ook! Ook!"] * (ord("L") - ord("A")) + ["Ook! Ook."])
        + (["Ook. Ook."] * (ord("G") - ord("A")) + ["Ook! Ook."])
        + (["Ook. Ook."] * (ord("{") - ord("G")) + ["Ook! Ook."])
        + (["Ook! Ook!"] * (ord("{") - ord("o")) + ["Ook! Ook."])
        + (["Ook! Ook!"] * (ord("o") - ord("k")) + ["Ook! Ook."])
        + (["Ook. Ook."] * (ord("}") - ord("k")) + ["Ook! Ook."])
    )
    assert solve_crypto_task(inv_flag) == "FLAG{ok}"


def test_auto_solve_modern_block_fernet_classical_and_encodings():
    import base64
    from Crypto.Cipher import AES, DES
    from Crypto.Util import Counter
    from Crypto.Util.Padding import pad
    from cryptography.fernet import Fernet
    from ctf_toolkit.crypto.classical import autokey_encrypt, base45_encode, gronsfeld_encrypt
    from ctf_toolkit.utils.flag_manager import get_flag_manager

    # 1. Fernet decryption
    fkey = Fernet.generate_key()
    ftok = Fernet(fkey).encrypt(b"GETSFLAG{fernet_ok}").decode()
    assert solve_crypto_task(f"key   = {fkey.decode()}\ntoken = {ftok}") == "GETSFLAG{fernet_ok}"

    # 2. AES-CTR without explicit 'aes-ctr' string (prefix 64-bit nonce)
    k_ctr = b"\x01" * 16
    nonce8 = b"\x02" * 8
    ctr_ct = AES.new(k_ctr, AES.MODE_CTR, counter=Counter.new(64, prefix=nonce8, initial_value=1, little_endian=False)).encrypt(
        b"GETSFLAG{ctr_ok}"
    )
    assert solve_crypto_task(
        f"key(hex)={k_ctr.hex()}\nnonce(hex)={nonce8.hex()} (prefix 64-bit counter)\nct(hex)={ctr_ct.hex()}"
    ) == "GETSFLAG{ctr_ok}"

    # 3. AES-GCM detected via tag(hex) + nonce(hex) without explicit mode string
    k_gcm = b"\x03" * 16
    nonce12 = b"\x04" * 12
    c_g = AES.new(k_gcm, AES.MODE_GCM, nonce=nonce12)
    ct_gcm, tag_gcm = c_g.encrypt_and_digest(b"GETSFLAG{gcm_ok}")
    assert solve_crypto_task(
        f"key(hex)={k_gcm.hex()}\nnonce(hex)={nonce12.hex()}\nct(hex)={ct_gcm.hex()}\ntag(hex)={tag_gcm.hex()}"
    ) == "GETSFLAG{gcm_ok}"

    # 4. Legacy DES-ECB
    k_des = b"12345678"
    ct_des = DES.new(k_des, DES.MODE_ECB).encrypt(pad(b"GETSFLAG{des_ok}", 8))
    assert solve_crypto_task(
        f"key(hex)={k_des.hex()}\nmode=DES-ECB (PKCS7)\nct(hex)={ct_des.hex()}"
    ) == "GETSFLAG{des_ok}"

    # 5. Vigenere autokey (must not collide with standard repeating Vigenere)
    ak_ct = autokey_encrypt("vigenereautokeyplain", "FLAG")
    assert solve_crypto_task(f"ciphertext: {ak_ct}\nprimer key: FLAG\n(Vigenère autokey)") == "vigenereautokeyplain"

    # 6. Gronsfeld & Polybius 5x5 & repeating XOR Indonesian crib
    gf_ct = gronsfeld_encrypt("gronsfeldtest", "31415")
    assert solve_crypto_task(f"ciphertext: {gf_ct}\nkey digits: 31415\n(Gronsfeld)") == "gronsfeldtest"
    assert solve_crypto_task("ciphertext: 35 34 31 54 12 24 45 43\n(Polybius 5x5, I=J)") == "polybius"
    xor_ct = bytes(b ^ ord("K") for b in b"GETSFLAG{xor_ok}")
    assert solve_crypto_task(f"ct(hex) = {xor_ct.hex()}\nhint: kunci berulang pendek") == "GETSFLAG{xor_ok}"

    # 7. Base45, RFC1924 Base85, bare Ascii85, Morse '/', single-line label, and binary CT{} filter
    b45_s = base45_encode(b"GETSFLAG{b45_ok}")
    b85_s = base64.b85encode(b"x=GETSFLAG{b85_ok}").decode()
    a85_s = base64.a85encode(b"x=GETSFLAG{a85_ok}", adobe=False).decode()
    assert solve_crypto_task(f"base45: {b45_s}") == "GETSFLAG{b45_ok}"
    assert solve_crypto_task(b85_s) == "GETSFLAG{b85_ok}"
    assert solve_crypto_task(a85_s) == "GETSFLAG{a85_ok}"
    assert solve_crypto_task("ciphertext: --/---/.-./.../.\n(Morse, pemisah '/')") == "MORSE"
    assert solve_crypto_task("resi: 71 69 84 83 70 76 65 71 123 111 107 125") == "GETSFLAG{ok}"
    assert get_flag_manager().extract_flags("noise ct{bad\x00\x1ectrl} text struct{x=1}") == []


