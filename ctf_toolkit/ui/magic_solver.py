from __future__ import annotations

import base64
import heapq
import re
import urllib.parse
import zlib
import gzip
from collections import Counter
from typing import Any

from ctf_toolkit.crypto.classical import atbash, rot_n
from ctf_toolkit.reversing.transforms import xor_bytes
from ctf_toolkit.ui.console import (
    HAS_RICH,
    get_rich_console,
    console_info,
    console_success,
    console_warn,
    console_error,
)
from ctf_toolkit.ui.inspector import calculate_shannon_entropy, inspect_output
from ctf_toolkit.ui.session import resolve_smart_input

try:
    from rich.tree import Tree
    from rich.panel import Panel
    from rich.table import Table
    from rich import box
except ImportError:
    pass


FLAG_PATTERN = rb"(?:TECHCOMFEST\d*|COMPFEST\d*|GEMASTIK\d*|WRECKIT\d*|HOLOGY\d*|SLASHROOT\d*|GETSFLAG|CTFLEARN|picoCTF|SEKAI|HIDC\d*|ARA\d*|CHTB|HTB|THM|ASIS|DICE|HOPE|OOO|ARKAV|LACTF|ACTF|LKS|CTF|FLAG|CT)\{([^}\r\n]{3,100})\}"
_FLAG_BYTES_RE = re.compile(FLAG_PATTERN, re.IGNORECASE)
_B64_CLEAN_RE = re.compile(rb"^[A-Za-z0-9+/=_-]{4,}$")
_WHITESPACE_RE = re.compile(rb"\s+")
_HEX_CLEAN_RE = re.compile(rb"^[0-9a-fA-F]+$")
_XOR_TABLES: tuple[bytes, ...] = tuple(
    bytes.maketrans(bytes(range(256)), bytes(b ^ k for b in range(256)))
    for k in range(256)
)
_B64_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")


def index_of_coincidence(data: bytes) -> float:
    """Calculate the Index of Coincidence (IC) for text bytes."""
    letters = [b for b in data if (65 <= b <= 90) or (97 <= b <= 122)]
    n = len(letters)
    if n <= 1:
        return 0.0
    counts = Counter(letters)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def score_plaintext(data: bytes) -> float:
    """Evaluate fitness of candidate plaintext:
    - High bonus for CTF flag patterns
    - High bonus for high printable ASCII ratio
    - Bonus for English-like Index of Coincidence (~0.065)
    - Bonus for reasonable text entropy (3.5 - 5.2)
    """
    if not data:
        return -100.0

    # 1. CTF Flag check (Instant high score)
    flag_match = _FLAG_BYTES_RE.search(data)
    if flag_match:
        return 10000.0 + len(data)

    total = len(data)
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    printable_ratio = printable / total

    # If mostly binary gibberish, heavy penalty
    if printable_ratio < 0.70:
        return printable_ratio * 10.0

    score = printable_ratio * 100.0

    # 2. English letter frequency / Index of Coincidence
    ic = index_of_coincidence(data)
    if 0.050 <= ic <= 0.085:
        score += 50.0

    # 3. Shannon Entropy
    ent = calculate_shannon_entropy(data)
    if 3.5 <= ent <= 5.5:
        score += 30.0
    elif ent > 7.0:
        score -= 40.0

    # 4. Common English words bonus
    common_words = [b" the ", b" and ", b" that ", b" with ", b" this ", b" for "]
    data_lower = data.lower()
    for w in common_words:
        if w in data_lower:
            score += 20.0

    return score


def apply_step(op: str, data: bytes) -> bytes | None:
    """Safely apply a single cryptographic/encoding transformation."""
    try:
        if op == "b64d":
            # Strip whitespace and require valid Base64/Base64URL characters
            clean = _WHITESPACE_RE.sub(b"", data)
            if not _B64_CLEAN_RE.fullmatch(clean):
                return None
            clean = clean.replace(b"-", b"+").replace(b"_", b"/")
            if len(clean) % 4 != 0:
                clean += b"=" * (4 - len(clean) % 4)
            res = base64.b64decode(clean, validate=True)
            return res if res and res != data else None

        if op == "b32d":
            clean = _WHITESPACE_RE.sub(b"", data).upper()
            if len(clean) % 8 != 0:
                clean += b"=" * (8 - len(clean) % 8)
            res = base64.b32decode(clean)
            return res if res and res != data else None

        if op == "hex_d":
            clean = _WHITESPACE_RE.sub(b"", data)
            if clean.lower().startswith(b"0x"):
                clean = clean[2:]
            if _HEX_CLEAN_RE.fullmatch(clean) and len(clean) >= 2 and len(clean) % 2 == 0:
                res = bytes.fromhex(clean.decode("ascii"))
                return res if res and res != data else None
            return None

        if op == "url_d":
            text = data.decode("latin1")
            unquoted = urllib.parse.unquote(text).encode("latin1")
            return unquoted if unquoted != data else None

        if op == "zlib_d":
            return zlib.decompress(data)

        if op == "gzip_d":
            return gzip.decompress(data)

        if op == "rot13":
            text = data.decode("latin1", errors="ignore")
            rotated = rot_n(text, 13).encode("latin1")
            return rotated if rotated != data else None

        if op == "atbash":
            text = data.decode("latin1", errors="ignore")
            res = atbash(text).encode("latin1")
            return res if res != data else None

        if op == "reverse":
            return data[::-1]

        if op == "a85d":
            clean = _WHITESPACE_RE.sub(b"", data)
            is_adobe = clean.startswith(b"<~") and clean.endswith(b"~>")
            if not is_adobe and not (len(clean) >= 8 and all(33 <= b <= 117 for b in clean) and any(b in b"!#$%&()*+,-.:;<=>?@[]^_`\"'" for b in clean)):
                return None
            res = base64.a85decode(clean, adobe=is_adobe)
            return res if res and res != data else None

        if op == "b85d":
            clean = _WHITESPACE_RE.sub(b"", data)
            b85_chars = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
            if len(clean) < 8 or not all(b in b85_chars for b in clean) or not any(b in b"!#$%&()*+-;<=>?@^_`{|}~" for b in clean):
                return None
            res = base64.b85decode(clean)
            return res if res and res != data else None

        if op == "b45d":
            from ctf_toolkit.crypto.classical import base45_decode
            clean = data.strip()
            if len(clean) < 6 or not all(chr(b) in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" for b in clean) or not any(chr(b) in " $%*+-./:" for b in clean):
                return None
            res = base45_decode(clean.decode("ascii"))
            return res if res and res != data else None

        if op == "b58d":
            from ctf_toolkit.crypto.classical import base58_decode
            clean = _WHITESPACE_RE.sub(b"", data)
            if len(clean) < 10 or not all(chr(b) in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" for b in clean):
                return None
            res = base58_decode(clean.decode("ascii"))
            if res and res != data and sum(1 for b in res if 32 <= b <= 126) / len(res) >= 0.85:
                return res
            return None

        if op.startswith("xor:"):
            key = int(op.split(":")[1], 16)
            return data.translate(_XOR_TABLES[key & 0xFF])

    except Exception:
        return None

    return None


CANDIDATE_OPS = [
    "b64d",
    "hex_d",
    "b32d",
    "a85d",
    "b85d",
    "b45d",
    "b58d",
    "url_d",
    "zlib_d",
    "gzip_d",
    "rot13",
    "atbash",
    "reverse",
]

COMMON_ENGLISH_WORDS = {
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "i", "it", "for", "not", "on", "with", "he",
    "as", "you", "do", "at", "this", "but", "his", "by", "from", "they", "we", "say", "her", "she", "or",
    "an", "will", "my", "one", "all", "would", "there", "their", "what", "so", "up", "out", "if", "about",
    "who", "get", "which", "go", "me", "when", "make", "can", "like", "time", "no", "just", "him", "know",
    "take", "people", "into", "year", "your", "good", "some", "could", "them", "see", "other", "than", "then",
    "now", "look", "only", "come", "its", "over", "think", "also", "back", "after", "use", "two", "how",
    "our", "work", "first", "well", "way", "even", "new", "want", "because", "any", "these", "give", "day",
    "most", "us", "test", "flag", "cross", "crossing", "rubicon", "secret", "hidden", "key", "crypto", "pass",
    "password", "admin", "user", "cyber", "apex", "found", "congrat", "congratulations", "easy", "simple",
    "crack", "solve", "solution", "hack", "hacker", "challenge", "super", "nice", "cool", "here"
}


def evaluate_english_readability(text: str) -> float:
    """Evaluate linguistic plausibility of decrypted text (word tokens, n-grams, vowels)."""
    text_lower = text.lower()
    score = 0.0
    tokens = re.split(r"[^a-z]+", text_lower)
    for tok in tokens:
        if len(tok) >= 2 and tok in COMMON_ENGLISH_WORDS:
            score += 15.0 * len(tok)
    for w in ("the", "and", "that", "with", "flag", "test", "cross", "rubicon", "secret"):
        if w in text_lower:
            score += 10.0
    letters = [c for c in text_lower if c.isalpha()]
    if letters:
        vowel_cnt = sum(1 for c in letters if c in "aeiou")
        v_ratio = vowel_cnt / len(letters)
        if 0.25 <= v_ratio <= 0.55:
            score += 20.0
        elif v_ratio < 0.10 or v_ratio > 0.70:
            score -= 30.0
    return score


def refine_flag_inner(data: bytes) -> tuple[bytes, list[str]]:
    """If data matches flag wrapper, test classic shift transformations on the inner content."""
    flag_m = _FLAG_BYTES_RE.search(data)
    if not flag_m:
        return data, []
    prefix = flag_m.group(0).split(b"{")[0].decode("latin-1")
    inner = flag_m.group(1).decode("latin-1", errors="ignore")

    base_score = evaluate_english_readability(inner)
    best_inner = inner
    best_shift = 0
    best_score = base_score

    for shift in range(1, 26):
        shifted = rot_n(inner, shift)
        s = evaluate_english_readability(shifted)
        if s > best_score:
            best_score = s
            best_inner = shifted
            best_shift = shift

    shifted_atbash = atbash(inner)
    s_atbash = evaluate_english_readability(shifted_atbash)
    if s_atbash > best_score and s_atbash > base_score + 15.0:
        return f"{prefix}{{{shifted_atbash}}}".encode("utf-8"), ["atbash_inner"]

    if best_shift != 0 and best_score > base_score + 15.0:
        return f"{prefix}{{{best_inner}}}".encode("utf-8"), [f"rot_inner:{best_shift}"]

    return data, []


def solve_magic(data: bytes, max_depth: int = 4, max_states: int = 150) -> tuple[bytes, list[str], float, list[dict]]:
    """A* Heuristic Tree Search to automatically crack layered encodings/ciphers:
    Returns (best_data, best_path, best_score, tree_history).
    """
    # 0. Whole-string Caesar/ROT probe before tree search (e.g. qjdpDUG{...} -> picoCTF{...})
    try:
        text_cand = data.decode("latin-1")
        for shift in range(1, 26):
            cand_rot = rot_n(text_cand, shift)
            if re.search(FLAG_PATTERN, cand_rot.encode("latin-1"), re.IGNORECASE):
                cand_bytes = cand_rot.encode("utf-8")
                refined, inner_path = refine_flag_inner(cand_bytes)
                path = [f"caesar:{shift}"] + inner_path
                return refined, path, 10000.0 + len(refined), []
    except Exception:
        pass

    initial_score = score_plaintext(data)
    if initial_score >= 10000.0:
        refined_data, inner_path = refine_flag_inner(data)
        if inner_path:
            return refined_data, inner_path, initial_score + 100.0, []
        return data, ["(direct)"], initial_score, []

    # Priority Queue stores (-score, depth, path, data)
    pq: list[tuple[float, int, list[str], bytes]] = []
    heapq.heappush(pq, (-initial_score, 0, [], data))

    visited: set[int] = {hash(data)}
    best_data = data
    best_path: list[str] = []
    best_score = initial_score

    tree_history: list[dict] = []
    states_count = 0

    while pq and states_count < max_states:
        neg_score, depth, path, current = heapq.heappop(pq)
        states_count += 1
        current_score = -neg_score

        if current_score > best_score:
            best_score = current_score
            best_data = current
            best_path = path

        # Found flag! Check if inner content is Caesar/ROT-shifted before short-circuiting
        if current_score >= 10000.0:
            refined_data, inner_path = refine_flag_inner(current)
            if inner_path:
                best_data = refined_data
                best_path = path + inner_path
                best_score = current_score + 100.0
            break

        if depth >= max_depth:
            continue

        # Check candidate transforms; avoid redundant alternating classical shuffles
        last_op = path[-1] if path else ""
        ops_to_try = [
            op for op in CANDIDATE_OPS
            if not (op in ("rot13", "atbash", "reverse") and (op == last_op or op in path))
        ]

        # Single-byte XOR candidate exploration (C-speed bytes.translate on preview slice)
        if len(current) >= 4:
            preview = current[:512]
            plen = len(preview)
            scored_keys = []
            for k in range(1, 256):
                dec = preview.translate(_XOR_TABLES[k])
                if _FLAG_BYTES_RE.search(dec):
                    ops_to_try.append(f"xor:0x{k:02x}")
                    break
                b64_cnt = sum(1 for b in dec if b in _B64_CHARS)
                prn_cnt = sum(1 for b in dec if 32 <= b <= 126 or b in (9, 10, 13))
                s_k = (b64_cnt / plen) * 60.0 + (prn_cnt / plen) * 40.0
                scored_keys.append((s_k, k))
            else:
                scored_keys.sort(reverse=True)
                for _, k in scored_keys[:4]:
                    op_k = f"xor:0x{k:02x}"
                    if op_k not in ops_to_try:
                        ops_to_try.append(op_k)

        for op in ops_to_try:
            nxt = apply_step(op, current)
            if nxt is None or not nxt or len(nxt) < 2:
                continue

            h = hash(nxt)
            if h in visited:
                continue
            visited.add(h)

            s = score_plaintext(nxt)
            new_path = path + [op]
            tree_history.append({
                "depth": depth + 1,
                "op": op,
                "score": s,
                "preview": nxt[:24],
                "path": " -> ".join(new_path),
            })

            heapq.heappush(pq, (-s, depth + 1, new_path, nxt))

    return best_data, best_path, best_score, tree_history


def render_magic_tree(data: bytes, best_path: list[str], history: list[dict]) -> None:
    """Render rich tree visualization of decoding paths explored."""
    console = get_rich_console()
    if HAS_RICH and console:
        tree = Tree(f"⚡ [bold cyan]Magic Search Root[/bold cyan] [dim]({len(data)} bytes)[/dim]")
        
        # Group by first-level branches
        branches: dict[str, Any] = {}
        for entry in history:
            op_chain = entry["path"].split(" -> ")
            root_op = op_chain[0]
            if root_op not in branches:
                branches[root_op] = tree.add(f"[bold yellow]{root_op}[/bold yellow]")
            
            leaf_style = "bold green" if entry["score"] >= 10000.0 else "dim"
            flag_marker = " 🏆 [FLAG]" if entry["score"] >= 10000.0 else ""
            prev_str = repr(entry['preview'])[:20]
            branches[root_op].add(
                f"[{leaf_style}]{entry['path']}[/{leaf_style}] -> {prev_str} [dim](score: {entry['score']:.1f}){flag_marker}[/dim]"
            )
        console.print(Panel(tree, title="[bold bright_white]A* Heuristic Search Tree[/bold bright_white]", border_style="cyan"))
    else:
        print("\n--- A* Search Branches ---")
        for h in history[:15]:
            print(f"  [{h['depth']}] {h['path']} -> {repr(h['preview'])[:24]} (score: {h['score']:.1f})")


def magic_interactive() -> None:
    """Interactive CLI runner for the Autonomous Magic Solver."""
    print("\n=== 🔮 Autonomous Magic Solver (Ciphey / A* Engine) ===")
    raw = input("Masukkan ciphertext / payload ($last, @file, hex:, b64:, atau teks): ").strip()
    if not raw:
        console_warn("Input kosong.")
        return

    try:
        data = resolve_smart_input(raw, as_bytes=True)
    except Exception as e:
        console_error(f"Gagal memproses input: {e}")
        return

    console_info(f"Menganalisis payload ({len(data)} bytes)... mencari solusi multi-hop...")
    best_data, best_path, best_score, history = solve_magic(data)

    render_magic_tree(data, best_path, history)

    if best_path and best_path != ["(direct)"]:
        console_success(f"Solusi ditemukan via: [bold yellow]{' -> '.join(best_path)}[/bold yellow] (Score: {best_score:.1f})")
    else:
        console_info("Tidak ada transformasi multi-hop yang menghasilkan teks lebih baik.")

    inspect_output(best_data, title=f"Magic Result ({' -> '.join(best_path) if best_path else 'original'})", op_name="magic_solver")
